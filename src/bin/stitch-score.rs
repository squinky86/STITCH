// Copyright (c) 2025 Jon Hood
// Licensed under the MIT license. See LICENSE file in the project root for full license information.

#![allow(clippy::future_not_send)]
#![allow(clippy::missing_errors_doc, clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]

use stitch::{db::open_database_read_only, stig::Stig, stig::StigCheck};

use anyhow::{Context, Result};
use clap::Parser;
use cvss::v3::Vector as V3Vector;
use cvss::v4::Vector;
use jiff::Timestamp;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::json;
use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    str::FromStr,
};
use uuid::Uuid;

/// Minimum number of unique CVEs that must be associated with a CWE before a score
/// is emitted. Below this, no score is produced. See `doc/scoring.md` §4.2.1.
const MINIMUM_CVES_TO_SCORE: usize = 5;

/// Minimum CVE pool size that lets a step short-circuit further data-gathering
/// within the current round. See `doc/scoring.md` §4.2.1.
const MINIMUM_CVES_TO_COMPLETE_ROUND: usize = 50;

/// The same CVE can be reached through several CWEs. Key by the unique
/// NVD ID so thresholds and aggregation both count it once.
type CvePool = HashMap<String, BaseMetrics>;

/// Only the eleven base metrics are required. Optional CVSS columns may be NULL.
const BASE_COLUMNS: &str = "attackVector, attackComplexity, attackRequirements,
    privilegesRequired, userInteraction, vulnConfidentialityImpact,
    vulnIntegrityImpact, vulnAvailabilityImpact, subConfidentialityImpact,
    subIntegrityImpact, subAvailabilityImpact";

struct BaseMetrics {
    attack_vector: String,
    attack_complexity: String,
    attack_requirements: String,
    privileges_required: String,
    user_interaction: String,
    vuln_confidentiality_impact: String,
    vuln_integrity_impact: String,
    vuln_availability_impact: String,
    sub_confidentiality_impact: String,
    sub_integrity_impact: String,
    sub_availability_impact: String,
}

impl BaseMetrics {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            attack_vector: row.get(0)?,
            attack_complexity: row.get(1)?,
            attack_requirements: row.get(2)?,
            privileges_required: row.get(3)?,
            user_interaction: row.get(4)?,
            vuln_confidentiality_impact: row.get(5)?,
            vuln_integrity_impact: row.get(6)?,
            vuln_availability_impact: row.get(7)?,
            sub_confidentiality_impact: row.get(8)?,
            sub_integrity_impact: row.get(9)?,
            sub_availability_impact: row.get(10)?,
        })
    }

    fn vector(&self) -> Result<String> {
        Ok(format!(
            "CVSS:4.0/AV:{}/AC:{}/AT:{}/PR:{}/UI:{}/VC:{}/VI:{}/VA:{}/SC:{}/SI:{}/SA:{}",
            map_metric(&self.attack_vector)?,
            map_metric(&self.attack_complexity)?,
            map_metric(&self.attack_requirements)?,
            map_metric(&self.privileges_required)?,
            map_metric(&self.user_interaction)?,
            map_metric(&self.vuln_confidentiality_impact)?,
            map_metric(&self.vuln_integrity_impact)?,
            map_metric(&self.vuln_availability_impact)?,
            map_metric(&self.sub_confidentiality_impact)?,
            map_metric(&self.sub_integrity_impact)?,
            map_metric(&self.sub_availability_impact)?,
        ))
    }
}

fn spreadsheet_safe(value: &str) -> String {
    let dangerous = value
        .chars()
        .find(|character| *character != ' ')
        .is_some_and(|character| matches!(character, '=' | '+' | '-' | '@' | '\t' | '\r' | '\n'));
    if dangerous {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

fn write_csv_fields<W: Write>(writer: W, fields: &[String]) -> Result<()> {
    let mut csv = csv::WriterBuilder::new()
        .quote_style(csv::QuoteStyle::Always)
        .terminator(csv::Terminator::CRLF)
        .from_writer(writer);
    let safe_fields: Vec<String> = fields.iter().map(|field| spreadsheet_safe(field)).collect();
    csv.write_record(safe_fields)?;
    csv.flush()?;
    Ok(())
}

fn write_csv_stdout(fields: &[String]) -> Result<()> {
    let stdout = io::stdout();
    write_csv_fields(stdout.lock(), fields)
}

fn write_score_header() -> Result<()> {
    write_csv_stdout(
        &[
            "CWE",
            "Title",
            "Abstraction",
            "Vector",
            "ASD STIG",
            "STIG Severity",
            "Control",
            "CCI",
            "Score",
        ]
        .map(str::to_string),
    )
}

fn score_value(vector: &str) -> Result<f64> {
    if vector.starts_with("CVSS:4.0") {
        Ok(Vector::from_str(vector)
            .context("Failed to parse CVSS 4.0 vector string")?
            .score()
            .value())
    } else if vector.starts_with("CVSS:3.1") || vector.starts_with("CVSS:3.0") {
        Ok(V3Vector::from_str(vector)
            .context("Failed to parse CVSS 3.x vector string")?
            .score()
            .value())
    } else {
        anyhow::bail!("Unsupported CVSS version. Only 3.0, 3.1, and 4.0 are supported.");
    }
}

fn write_score_record(details: Option<&CWEDetails>, vector: &str, score: f64) -> Result<()> {
    // A scored CVE can lack any CWE assignment. Keep the usual nine columns
    // without reporting a fabricated weakness, STIG rule or control.
    let mut fields: [String; 9] = std::array::from_fn(|_| String::new());
    if let Some(d) = details {
        fields[0] = d.id.to_string();
        fields[1].clone_from(&d.name);
        fields[2].clone_from(&d.abstraction);
        fields[4].clone_from(&d.disaid);
        fields[5].clone_from(&d.severity);
        fields[6].clone_from(&d.control);
        fields[7].clone_from(&d.cci);
    }
    fields[3] = vector.to_string();
    fields[8] = format!("{score:.1}");
    write_csv_stdout(&fields)
}

fn valid_control_id(control: &str) -> bool {
    let Some((family, number)) = control.split_once('-') else {
        return false;
    };
    if family.len() != 2 || !family.bytes().all(|byte| byte.is_ascii_uppercase()) {
        return false;
    }
    if let Some((base, enhancement)) = number.split_once('(') {
        !base.is_empty()
            && base.bytes().all(|byte| byte.is_ascii_digit())
            && enhancement.ends_with(')')
            && enhancement[..enhancement.len() - 1]
                .bytes()
                .all(|byte| byte.is_ascii_digit())
            && enhancement.len() > 1
    } else {
        !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
    }
}

fn get_controls_from_controls(controls: Vec<String>, db_path: &str) -> Result<()> {
    if controls.is_empty() || controls.iter().any(|control| control.trim().is_empty()) {
        anyhow::bail!("At least one non-empty RMF control identifier is required");
    }
    let conn = open_database_read_only(db_path)?;

    let placeholders = controls.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let query_controls = format!(
        "
		SELECT DISTINCT
			c.number as control_number,
			c.name as control_name,
			c.description as control_description,
			f.abbr as family_abbreviation,
			f.name as family_name,
			c.id as control_id
		FROM RMFCCI rc
		JOIN RMFControl c ON rc.RMFControlId = c.id
		JOIN RMFFamily f ON c.RMFFamilyId = f.id
		WHERE c.number IN ({placeholders})"
    );

    // Prepare statement to find all CCIs for a given control
    let mut stmt_ccis = conn.prepare("SELECT id FROM RMFCCI WHERE RMFControlId = ?1")?;

    let mut stmt_controls = conn.prepare(&query_controls)?;

    let mut unique_controls: HashMap<u32, serde_json::Value> = HashMap::new();

    let rows =
        stmt_controls.query_map(rusqlite::params_from_iter(controls.iter()), |row: &Row| {
            let control_number: String = row.get(0)?;
            let control_name: String = row.get(1)?;
            let control_desc: String = row.get(2)?;
            let family_abbr: String = row.get(3)?;
            let family_name: String = row.get(4)?;
            let control_id: u32 = row.get(5)?;

            Ok((
                control_id,
                json!({
                    "control": control_number,
                    "name": control_name,
                    "description": control_desc,
                    "family": {
                        "abbreviation": family_abbr,
                        "name": family_name
                    }
                }),
            ))
        })?;

    for row in rows {
        let (control_id, control_json) = row?;
        // Add to map. If already present, it's just ignored.
        unique_controls.entry(control_id).or_insert(control_json);
    }

    let matched_controls: HashSet<String> = unique_controls
        .values()
        .filter_map(|control| control.get("control")?.as_str().map(str::to_string))
        .collect();
    let missing_controls: Vec<&str> = controls
        .iter()
        .filter(|control| !matched_controls.contains(control.as_str()))
        .map(String::as_str)
        .collect();
    if !missing_controls.is_empty() {
        anyhow::bail!(
            "No database record found for RMF control(s): {}",
            missing_controls.join(", ")
        );
    }

    let mut output_controls: Vec<serde_json::Value> = Vec::new();

    for (control_id, mut control_json) in unique_controls {
        // Find all CCIs for this control_id
        let cci_rows = stmt_ccis.query_map([control_id], |row| {
            let cci_id: u32 = row.get(0)?;
            Ok(json!(format!("CCI-{:06}", cci_id)))
        })?;

        // Collect the CCIs into a JSON array
        let cci_list: Vec<serde_json::Value> = cci_rows.collect::<rusqlite::Result<Vec<_>>>()?;

        // Add the control_id and cci_list to the JSON object
        if let Some(obj) = control_json.as_object_mut() {
            obj.insert("control_id".to_string(), json!(control_id));
            obj.insert("ccis".to_string(), json!(cci_list));
        }

        output_controls.push(control_json);
    }

    let result = json!({
        "timestamp": format!("{:.3}", Timestamp::now()),
        "controls": output_controls // This is now an array of controls, each with its own CCI list
    });

    println!("{}", serde_json::to_string_pretty(&result)?);

    Ok(())
}

fn get_controls_from_ccis(ccis: &[u32], db_path: &str) -> Result<()> {
    if ccis.is_empty() {
        anyhow::bail!("At least one valid CCI identifier is required");
    }
    let conn = open_database_read_only(db_path)?;

    // Prepare statement to find controls for a single CCI
    let query_controls = "
		SELECT DISTINCT
			c.number as control_number,
			c.name as control_name,
			c.description as control_description,
			f.abbr as family_abbreviation,
			f.name as family_name,
			c.id as control_id
		FROM RMFCCI rc
		JOIN RMFControl c ON rc.RMFControlId = c.id
		JOIN RMFFamily f ON c.RMFFamilyId = f.id
		WHERE rc.id = ?1";

    let mut stmt_controls = conn.prepare(query_controls)?;

    // Prepare statement to find all CCIs for a given control
    let placeholders = ccis.iter().map(|_| "?").collect::<Vec<_>>().join(", ");
    let sql_ccis =
        format!("SELECT id FROM RMFCCI WHERE RMFControlId = ?1 AND id IN ({placeholders})");
    let mut stmt_ccis = conn.prepare(&sql_ccis)?;

    let mut unique_controls: HashMap<u32, serde_json::Value> = HashMap::new();
    let mut matched_ccis: HashSet<u32> = HashSet::new();

    for cci_id in ccis {
        let rows = stmt_controls.query_map([cci_id], |row: &Row| {
            let control_number: String = row.get(0)?;
            let control_name: String = row.get(1)?;
            let control_desc: String = row.get(2)?;
            let family_abbr: String = row.get(3)?;
            let family_name: String = row.get(4)?;
            let control_id: u32 = row.get(5)?;

            Ok((
                control_id,
                json!({
                    "control": control_number,
                    "name": control_name,
                    "description": control_desc,
                    "family": {
                        "abbreviation": family_abbr,
                        "name": family_name
                    }
                }),
            ))
        })?;

        for row in rows {
            let (control_id, control_json) = row?;
            matched_ccis.insert(*cci_id);
            // Add to map. If already present, it's just ignored.
            unique_controls.entry(control_id).or_insert(control_json);
        }
    }

    let missing_ccis: Vec<String> = ccis
        .iter()
        .filter(|cci| !matched_ccis.contains(cci))
        .map(|cci| format!("CCI-{cci:06}"))
        .collect();
    if !missing_ccis.is_empty() {
        anyhow::bail!(
            "No database record found for CCI(s): {}",
            missing_ccis.join(", ")
        );
    }

    let mut output_controls: Vec<serde_json::Value> = Vec::new();

    for (control_id, mut control_json) in unique_controls {
        // Find all CCIs for this control_id
        let mut tmp_params: Vec<u32> = Vec::new();
        tmp_params.push(control_id);
        tmp_params.append(&mut ccis.to_owned());
        let cci_rows = stmt_ccis.query_map(rusqlite::params_from_iter(tmp_params), |row| {
            let cci_id: u32 = row.get(0)?;
            Ok(json!(format!("CCI-{:06}", cci_id)))
        })?;

        // Collect the CCIs into a JSON array
        let cci_list: Vec<serde_json::Value> = cci_rows.collect::<rusqlite::Result<Vec<_>>>()?;

        // Add the control_id and cci_list to the JSON object
        if let Some(obj) = control_json.as_object_mut() {
            obj.insert("control_id".to_string(), json!(control_id));
            obj.insert("ccis".to_string(), json!(cci_list));
        }

        output_controls.push(control_json);
    }

    let result = json!({
        "timestamp": format!("{:.3}", Timestamp::now()),
        "controls": output_controls // This is now an array of controls, each with its own CCI list
    });

    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}

fn mean_impact(iter: impl Iterator<Item = String>, affects: bool) -> String {
    if !affects {
        return String::from("NONE");
    }
    let scores: Vec<u32> = iter
        .map(|s| match s.as_str() {
            "LOW" => 1,
            "HIGH" => 3,
            _ => 0,
        })
        .collect();

    let score: u32 = scores.iter().sum();

    let count = scores.len();

    // Handle the division by zero case for an empty iterator
    if count == 0 {
        return String::from("NONE");
    }

    #[allow(clippy::cast_precision_loss)]
    let average = (score as f32) / (count as f32);

    if average < 0.33 {
        return String::from("NONE");
    } else if average < 2.0 {
        return String::from("LOW");
    }

    String::from("HIGH")
}

/// Calculates the mode (most frequent value) of a sequence of items.
#[allow(clippy::needless_pass_by_value)]
fn mode(iter: impl Iterator<Item = String>, list: Vec<String>) -> String {
    // Step 0: Set the initial HashMaps
    let mut counts: HashMap<String, usize> = HashMap::new();
    for item in &list {
        counts.insert(item.clone(), 0);
    }

    // Step 1: Count the frequency of each item from the iterator.
    // A HashMap is used to store items and their corresponding counts.
    for item in iter {
        *counts.entry(item).or_insert(0) += 1;
    }

    // Handle the edge case of an empty iterator. Since the function must
    // return a String, we'll return an empty one.
    if counts.is_empty() {
        return String::new();
    }

    // Step 2: Find the maximum frequency.
    // The .unwrap() is safe here because we've already handled the empty case.
    let max_freq = *counts.values().max().unwrap();

    // Step 3: Collect all items that have the maximum frequency.
    // We use into_iter() to take ownership of the strings from the map.
    let modes: Vec<String> = counts
        .into_iter()
        .filter(|(_, count)| *count == max_freq)
        .map(|(item, _)| item)
        .collect();

    // Step 4: Determine the result.
    if modes.len() == 1 {
        // If there is a single unique mode, return it.
        // .into_iter().next().unwrap() efficiently moves the String out of the Vec.
        return modes.into_iter().next().unwrap();
    }
    // If there is a tie, use the provided list to resolve it.
    // For performance, convert the modes into a HashSet for quick lookups.
    let mode_set: Vec<String> = modes.into_iter().collect();

    // Iterate through the tie-breaker list.
    for item in &list {
        if mode_set.contains(item) {
            return item.clone();
        }
    }

    //should not get here
    String::from("N/A")
}

/// Maps a CVSS metric's full name to its single-letter abbreviation.
fn map_metric(metric: &str) -> Result<&'static str> {
    match metric {
        // Attack Vector (AV)
        "NETWORK" | "NONE" | "NEGLIGIBLE" | "NO" => Ok("N"),
        "ADJACENT" | "ACTIVE" | "ATTACKED" | "AUTOMATIC" => Ok("A"),
        "LOCAL" | "LOW" => Ok("L"),
        "PHYSICAL" | "PRESENT" | "PASSIVE" | "PROOF_OF_CONCEPT" => Ok("P"),

        // Attack Complexity (AC) & Privileges Required (PR) & Impacts (VC, VI, etc.)
        "HIGH" => Ok("H"),

        // Exploit Maturity (E)
        "NOT_DEFINED" => Ok("X"),
        "UNREPORTED" | "USER" => Ok("U"),

        // Automatable (AU)
        "YES" => Ok("Y"),

        // Provider Urgency (U)
        "RED" => Ok("RED"),
        "AMBER" => Ok("AMBER"),
        "GREEN" => Ok("GREEN"),
        "CLEAR" => Ok("CLEAR"),

        // Recovery (R)
        "IRRECOVERABLE" => Ok("I"),

        // Value Density (V)
        "DIFFUSE" => Ok("D"),
        "CONCENTRATED" => Ok("C"),

        // Vulnerability Response Effort (RE) & C/I/A Requirements
        "MODERATE" | "MEDIUM" => Ok("M"),

        // Modified Subsequent System Impacts
        "SAFETY" => Ok("S"),

        _ => Err(anyhow::anyhow!("Unknown CVSS metric value: {metric}")),
    }
}

/// Score CVSS vectors and CVEs, estimate CWE and STIG scores, or export compliance data.
#[allow(clippy::struct_excessive_bools)]
#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    /// A CVSS vector, CVE ID, CWE ID, SV ID, CWES for all active weaknesses, or an export list
    input: String,

    /// Path to the STITCH database file
    #[arg(short, long, default_value = "stitch.db")]
    db: String,

    /// Verbose output of how the scoring is done
    #[arg(short, long)]
    pub verbose: bool,

    /// Export STIG checks as a CKLB JSON file (input should be comma-separated SV IDs)
    #[arg(short = 's', long)]
    pub cklb: bool,

    /// Export JSON of the RMF control information associated with a list of comma-separated CCIs
    #[arg(short = 'c', long)]
    pub ccis: bool,

    /// Export JSON of the RMF control information associated with a list of comma-separated RMF controls
    #[arg(short = 'r', long)]
    pub controls: bool,
}

fn export_stig_json(stig_ids: &str, db_path: &str) -> Result<()> {
    let conn = open_database_read_only(db_path)?;

    // Lowercase both sides at comparison time. The previous
    // `replace("ULE", "ule").replace("R", "r")` normalization was a footgun:
    // any stray uppercase `R` in the ID body got silently lower-cased too.
    let ids: Vec<String> = stig_ids
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();

    let mut stmt_stig =
        conn.prepare("SELECT id, title, version, stigId, release, identifier FROM STIG")?;
    let stig_iterator = stmt_stig.query_map([], |row: &Row| {
        Ok(Stig {
            id: row.get(0)?,
            title: row.get(1)?,
            version: row.get(2)?,
            stig_id: row.get(3)?,
            release: row.get(4)?,
            identifier: row.get(5)?,
        })
    })?;

    let stigs: Vec<Stig> = stig_iterator.collect::<Result<Vec<Stig>, _>>()?;

    let mut result_stigs: Vec<serde_json::Value> = Vec::new();
    let mut matched_ids: HashSet<String> = HashSet::new();

    for stig in stigs {
        let stig_uuid = Uuid::new_v4().to_string();
        let mut result_checks: Vec<serde_json::Value> = Vec::new();

        let mut stmt_check = conn.prepare(
            "SELECT
					id,
					CheckContent,
					CheckSys,
					DISAId,
					Documentable,
					FalseNegatives,
					FalsePositives,
					FixText,
					IAControls,
					MitigationControl,
					Mitigations,
					PotentialImpacts,
					Reference,
					Responsibility,
					Severity,
					SeverityOverrideGuidance,
					ThirdPartyTools,
					Title,
					VULNGroupId,
					VULNId,
					Version,
					VulnDiscussion,
					Weight,
					CWEId,
					LegacyIds,
					CheckContentRefHref,
					CheckContentRefName,
					GroupDescription
				FROM STIGCheck
				WHERE STIGId = ?1",
        )?;

        let stigchecks: Vec<StigCheck> = stmt_check
            .query_map([stig.id], |row| {
                Ok(StigCheck {
                    id: row.get::<_, u32>(0)?,
                    check_content: row.get::<_, String>(1)?,
                    check_sys: row.get::<_, String>(2)?,
                    disa_id: row.get::<_, String>(3)?,
                    documentable: row.get::<_, Option<bool>>(4)?.unwrap_or_default(),
                    false_negatives: row.get::<_, Option<String>>(5)?.unwrap_or_default(),
                    false_positives: row.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    fix_text: row.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    ia_controls: row.get::<_, Option<String>>(8)?.unwrap_or_default(),
                    mitigation_control: row.get::<_, Option<String>>(9)?.unwrap_or_default(),
                    mitigations: row.get::<_, Option<String>>(10)?.unwrap_or_default(),
                    potential_impacts: row.get::<_, Option<String>>(11)?.unwrap_or_default(),
                    reference: row.get::<_, Option<String>>(12)?.unwrap_or_default(),
                    responsibility: row.get::<_, Option<String>>(13)?.unwrap_or_default(),
                    stig_id: stig.id,
                    severity: row.get::<_, String>(14)?,
                    severity_override_guidance: row
                        .get::<_, Option<String>>(15)?
                        .unwrap_or_default(),
                    third_party_tools: row.get::<_, Option<String>>(16)?.unwrap_or_default(),
                    title: row.get::<_, String>(17)?,
                    vuln_group_id: row.get::<_, String>(18)?,
                    vuln_id: row.get::<_, String>(19)?,
                    version: row.get::<_, String>(20)?,
                    vuln_discussion: row.get::<_, Option<String>>(21)?.unwrap_or_default(),
                    weight: row.get::<_, f32>(22)?,
                    cwe_id: row.get::<_, Option<u32>>(23)?,
                    legacy_ids: row.get::<_, String>(24)?,
                    check_content_ref_href: row.get::<_, Option<String>>(25)?.unwrap_or_default(),
                    check_content_ref_name: row.get::<_, Option<String>>(26)?.unwrap_or_default(),
                    group_description: row.get::<_, Option<String>>(27)?.unwrap_or_default(),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;

        for stigcheck in stigchecks {
            let mut legacy_ids: Vec<serde_json::Value> = Vec::new();
            for lid in stigcheck.legacy_ids.split(',').filter(|id| !id.is_empty()) {
                legacy_ids.push(json!(lid));
            }

            let mut stmt_ccis =
                conn.prepare("SELECT CCIId FROM MapSTIGCheckCCI WHERE STIGCheckId = ?1")?;

            let ccis: Vec<serde_json::Value> = stmt_ccis
                .query_map([stigcheck.id], |row| {
                    Ok(json!(format!("CCI-{:06}", row.get::<_, u32>(0)?)))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let disa_id_lc = stigcheck.disa_id.to_ascii_lowercase();
            // Accept the stable SV ID, the revision, and the full rule ID.
            // A truncated ID such as "SV-" must never open the whole benchmark.
            let revision = disa_id_lc.strip_suffix("_rule").unwrap_or(&disa_id_lc);
            let stable = revision.split_once('r').map_or(revision, |(id, _)| id);
            let mut selected = false;
            for id in &ids {
                if id == stable || id == revision || id == &disa_id_lc {
                    matched_ids.insert(id.clone());
                    selected = true;
                }
            }
            let (status, finding_details) = if selected {
                (
                    "open".to_string(),
                    "|organization| identified findings against this check.".to_string(),
                )
            } else {
                ("not_reviewed".to_string(), String::new())
            };

            let check = json!({
                "uuid": Uuid::new_v4().to_string(),
                "stig_uuid": stig_uuid,
                "group_id": stigcheck.vuln_id,
                "group_id_src": stigcheck.vuln_id,
                "rule_id": stigcheck.disa_id.replace("_rule", ""),
                "rule_id_src": stigcheck.disa_id,
                // Preserve the decimal point in whole weights ("10.0") without
                // rounding fractional weights to a fixed number of places.
                "weight": format!("{:?}", stigcheck.weight),
                "classification": "Unclassified",
                "severity": stigcheck.severity,
                "rule_version": stigcheck.version,
                "group_title": stigcheck.title,
                "rule_title": stigcheck.title,
                "reference_identifier": stigcheck.reference,
                "fix_text": stigcheck.fix_text,
                "false_positives": stigcheck.false_positives,
                "false_negatives": stigcheck.false_negatives,
                "discussion": stigcheck.vuln_discussion,
                "check_content": stigcheck.check_content,
                "documentable": stigcheck.documentable.to_string(),
                "mitigations": stigcheck.mitigations,
                "potential_impacts": stigcheck.potential_impacts,
                "third_party_tools": stigcheck.third_party_tools,
                "mitigation_control": stigcheck.mitigation_control,
                "responsibility": stigcheck.responsibility,
                "security_override_guidance": stigcheck.severity_override_guidance,
                "ia_controls": stigcheck.ia_controls,
                "check_content_ref": {
                    "href": stigcheck.check_content_ref_href,
                    "name": stigcheck.check_content_ref_name
                },
                "legacy_ids": legacy_ids,
                "ccis": ccis,
                "group_tree": [
                    {
                        "id": stigcheck.vuln_id,
                        "title": stigcheck.vuln_group_id,
                        "description": stigcheck.group_description
                    }
                ],
                "status": status,
                "overrides": {},
                "comments": "",
                "finding_details": finding_details,
                "srg_id": stigcheck.vuln_group_id
            });
            result_checks.push(check);
        }

        let result_stig = json!({
            "stig_name": stig.title,
            "display_name": stig.title.replace("Security Technical Implementation Guide", "").replace("Security Requirements Guide", "").trim(),
            "stig_id": stig.stig_id,
            "release_info": stig.release,
            "version": stig.version,
            "uuid": stig_uuid,
            "reference_identifier": stig.identifier,
            "size": result_checks.len(),
            "rules": result_checks
        });

        result_stigs.push(result_stig);
    }

    let missing_ids: Vec<&str> = ids
        .iter()
        .filter(|id| !matched_ids.contains(id.as_str()))
        .map(String::as_str)
        .collect();
    if !missing_ids.is_empty() {
        anyhow::bail!(
            "No database record found for STIG rule(s): {}",
            missing_ids.join(", ")
        );
    }

    let json = json!({
        "title": "|projName| Checklist",
        "id": Uuid::new_v4().to_string(),

        "stigs": result_stigs,
        "active": true,
        "mode": 2,
        "has_path": false,
        "target_data": {
            "target_type": "Computing",
            "host_name": "|projName|",
            "ip_address": "",
            "mac_address": "",
            "fqdn": "",
            "comments": "",
            "role": "None",
            "is_web_database": false,
            "technology_area": "",
            "web_db_site": "",
            "web_db_instance": "",
            "classification": null
        },
        "cklb_version": "1.0"
    });

    println!("{}", serde_json::to_string_pretty(&json)?);
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let input = args.input.trim().to_uppercase();

    if args.cklb {
        let stig_ids: Vec<&str> = input
            .split(',')
            .map(str::trim)
            .filter(|id| !id.is_empty())
            .collect();
        if stig_ids.is_empty() || stig_ids.iter().any(|id| !id.starts_with("SV-")) {
            anyhow::bail!("CKLB export requires one or more comma-separated SV identifiers");
        }
        export_stig_json(&stig_ids.join(","), &args.db)?;
    } else if args.ccis {
        let mut ccis: Vec<u32> = input
            .split(',')
            .map(|s| {
                s.trim()
                    .to_ascii_uppercase()
                    .trim_start_matches("CCI-")
                    .parse::<u32>()
                    .with_context(|| format!("Invalid CCI identifier: {s}"))
            })
            .collect::<Result<Vec<_>>>()?;
        if ccis.contains(&0) {
            anyhow::bail!("CCI identifiers must be greater than zero");
        }
        ccis.sort_unstable();
        ccis.dedup();

        get_controls_from_ccis(&ccis, &args.db)?;
    } else if args.controls {
        let mut controls: Vec<String> = input
            .split(',')
            .map(str::trim)
            .filter(|control| !control.is_empty())
            .map(str::to_ascii_uppercase)
            .collect();
        if controls.is_empty() || controls.iter().any(|control| !valid_control_id(control)) {
            anyhow::bail!("Invalid RMF control identifier list");
        }
        controls.sort();
        controls.dedup();

        get_controls_from_controls(controls, &args.db)?;
    } else if input.starts_with("CVSS:") {
        score_from_vector(&input, &args)?;
    } else if input.starts_with("CVE-") {
        score_from_cve(&input, &args.db, &args)?;
    } else if let Some(id) = input.strip_prefix("CWE-") {
        let cwe = id.parse().context("Invalid CWE identifier")?;
        let conn = open_database_read_only(&args.db)?;
        score_from(&conn, &cwe_details(&conn, cwe, None)?, &args)?;
    } else if input == "CWES" {
        score_cwes(&args.db, &args)?;
    } else if input.starts_with("SV-") {
        score_from_stig(&input, &args.db, &args)?;
    } else {
        anyhow::bail!("Expected a CVSS vector, CVE ID, CWE ID, SV ID, or CWES");
    }

    Ok(())
}

/// Calculates and prints the score from a given CVSS vector string.
fn score_from_vector(vector: &str, args: &Args) -> Result<()> {
    if args.verbose {
        println!(); // Add a blank line for better formatting
    }

    if vector.starts_with("CVSS:4.0") {
        let base = Vector::from_str(vector).context("Failed to parse CVSS 4.0 vector string")?;
        if args.verbose {
            println!("CVSS 4.0 Vector: {vector}");
            println!("Qualitative Severity: {}", base.score().severity());
            println!("Base Score: {:.1}", base.score().value());
        } else {
            println!("{:.1}", base.score().value());
        }
    } else if vector.starts_with("CVSS:3.1") || vector.starts_with("CVSS:3.0") {
        let base = V3Vector::from_str(vector).context("Failed to parse CVSS 3.x vector string")?;
        if args.verbose {
            println!("CVSS 3.x Vector: {vector}");
            println!("Qualitative Severity: {}", base.severity());
            println!("Base Score: {:.1}", base.score().value());
        } else {
            println!("{:.1}", base.score().value());
        }
    } else {
        anyhow::bail!("Unsupported CVSS version. Only 3.0, 3.1, and 4.0 are supported.");
    }
    Ok(())
}

/// Score the CVE's own primary metrics, independent of any CWE estimate.
fn score_from_cve(cve_id: &str, db_path: &str, args: &Args) -> Result<()> {
    let conn = open_database_read_only(db_path)?;
    let mut stmt = conn.prepare(&format!(
        "SELECT {BASE_COLUMNS}, id, scoreVersion FROM Vulnerability WHERE NVDId = ?1"
    ))?;
    let mut rows = stmt.query([cve_id])?;
    let row = rows
        .next()?
        .with_context(|| format!("Could not find CVE '{cve_id}' in the database."))?;
    let id: u32 = row.get("id")?;
    let version: u32 = row.get("scoreVersion")?;
    if version == 0 {
        anyhow::bail!("{cve_id} has no primary CVSS score in the database");
    }
    let vector = BaseMetrics::from_row(row)?.vector()?;
    if args.verbose {
        println!(
            "Found CVE: {cve_id} using CVSS Version {version}. Constructing CVSS 4.0 vector from database: {vector}."
        );
        return score_from_vector(&vector, args);
    }

    // ORDER BY in an IN subquery does not determine which CWE appears first.
    let cwe_id = conn
        .query_row(
            "SELECT WeaknessId FROM MapVulnerabilityWeakness
         WHERE VulnerabilityId = ?1 ORDER BY [Primary] DESC, WeaknessId LIMIT 1",
            [id],
            |row| row.get::<_, u32>(0),
        )
        .optional()?;
    let details = cwe_id
        .map(|cwe| cwe_details(&conn, cwe, None))
        .transpose()?;
    write_score_record(details.as_ref(), &vector, score_value(&vector)?)
}

fn score_cwes(db_path: &str, args: &Args) -> Result<()> {
    let conn = open_database_read_only(db_path)?;

    let mut stmt = conn.prepare("SELECT id FROM Weakness ORDER BY id")?;
    let cwes = stmt.query_map([], |row| row.get::<_, u32>(0))?;
    if !args.verbose {
        write_score_header()?;
    }
    for id in cwes {
        let details = cwe_details(&conn, id?, None)?;
        if args.verbose {
            println!("\n=== Scoring CWE-{} {} ===", details.id, details.name);
        }
        score_from(&conn, &details, args)?;
    }
    Ok(())
}

/// Fetch base metrics for primary mappings at the requested CVSS version.
fn get_cve_data_by_weakness(
    conn: &Connection,
    score_version: u32,
    weakness_id: u32,
) -> Result<Vec<(String, BaseMetrics)>> {
    let mut stmt = conn.prepare_cached(&format!(
        "SELECT {BASE_COLUMNS}, NVDId FROM Vulnerability
         WHERE id IN (SELECT VulnerabilityId FROM MapVulnerabilityWeakness
                      WHERE WeaknessId = ?2 AND [Primary] = 1)
           AND scoreVersion = ?1"
    ))?;
    let rows = stmt.query_map(params![score_version, weakness_id], |row| {
        Ok((row.get("NVDId")?, BaseMetrics::from_row(row)?))
    })?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

/// Fetches child CWEs given a weakness ID in a given View.
fn get_child_cwes(conn: &Connection, weakness_id: u32, view_id: u32) -> Result<Vec<u32>> {
    let mut stmt = conn.prepare(
        "SELECT source_id FROM WeaknessRelationship
         WHERE target_id = ?1 AND view_id = ?2 AND nature = 'ChildOf'",
    )?;

    let cwe_iter = stmt.query_map(params![weakness_id, view_id], |row| row.get(0))?;

    // Collect the results into a Vec.
    let results = cwe_iter.collect::<Result<Vec<u32>, rusqlite::Error>>()?;

    Ok(results)
}

/// Fetches parent CWEs given a weakness ID in a given View.
fn get_parent_cwes(conn: &Connection, weakness_id: u32, view_id: u32) -> Result<Vec<u32>> {
    let mut stmt = conn.prepare(
        "SELECT target_id FROM WeaknessRelationship
         WHERE source_id = ?1 AND view_id = ?2 AND nature = 'ChildOf'",
    )?;

    let cwe_iter = stmt.query_map(params![weakness_id, view_id], |row| row.get(0))?;

    // Collect the results into a Vec.
    let results = cwe_iter.collect::<Result<Vec<u32>, rusqlite::Error>>()?;

    Ok(results)
}

#[derive(Debug, Clone)]
#[allow(clippy::struct_excessive_bools)]
struct CWEDetails {
    id: u32,
    name: String,
    abstraction: String,
    category: bool,
    view: bool,
    confidentiality: bool,
    integrity: bool,
    availability: bool,
    disaid: String,
    severity: String,
    control: String,
    cci: String,
}

/// Look up one weakness and optional compliance metadata. STIG and CWE
/// defaults are directional, so an explicit rule takes precedence here.
fn cwe_details(conn: &Connection, cwe_id: u32, rule_id: Option<u32>) -> Result<CWEDetails> {
    conn.query_row(
        "SELECT w.id, w.name, w.abstraction, w.category, w.view,
                w.confidentiality, w.integrity, w.availability,
                coalesce(s.DISAId, ''), coalesce(s.Severity, ''),
                coalesce(group_concat(DISTINCT r.number ORDER BY c.id), ''),
                coalesce('CCI-' || group_concat(c.id ORDER BY c.id), '')
         FROM Weakness w
         LEFT JOIN STIGCheck s ON s.id = coalesce(?2, w.STIGCheckId)
         LEFT JOIN MapSTIGCheckCCI m ON s.id = m.STIGCheckId
         LEFT JOIN RMFCCI c ON m.CCIId = c.id
         LEFT JOIN RMFControl r ON c.RMFControlId = r.id
         WHERE w.id = ?1 GROUP BY w.id",
        params![cwe_id, rule_id],
        |row| {
            Ok(CWEDetails {
                id: row.get(0)?,
                name: row.get(1)?,
                abstraction: row.get(2)?,
                category: row.get(3)?,
                view: row.get(4)?,
                confidentiality: row.get(5)?,
                integrity: row.get(6)?,
                availability: row.get(7)?,
                disaid: row.get(8)?,
                severity: row.get(9)?,
                control: row.get(10)?,
                cci: row.get(11)?,
            })
        },
    )
    .with_context(|| format!("Could not find CWE-{cwe_id} in the database"))
}

fn score_from_stig(stig_id: &str, db_path: &str, args: &Args) -> Result<()> {
    let conn = open_database_read_only(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT id, CWEId FROM STIGCheck
         WHERE DISAId LIKE (?1 || '%') ESCAPE '\\' COLLATE NOCASE LIMIT 2",
    )?;
    let mut rows = stmt.query([stitch::common::escape_like(stig_id)])?;
    let row = rows
        .next()?
        .context("No matching STIG rule was found in the database")?;
    let rule_id = row.get(0)?;
    let cwe_id: Option<u32> = row.get(1)?;
    if rows.next()?.is_some() {
        anyhow::bail!("Ambiguous STIG rule prefix '{stig_id}' matches multiple rules");
    }
    let cwe_id = cwe_id.context("No matching CWE/STIG mapping was found in the database")?;
    score_from(&conn, &cwe_details(&conn, cwe_id, Some(rule_id))?, args)
}

fn score_from(conn: &Connection, details: &CWEDetails, args: &Args) -> Result<()> {
    if args.verbose {
        println!("Found CWE: CWE-{}", details.id);
    }

    if details.category {
        if args.verbose {
            println!("Groupings cannot be scored.");
        }
        return Ok(());
    }

    if details.view {
        if args.verbose {
            println!("Views cannot be scored.");
        }
        return Ok(());
    }

    if details.name.starts_with("DEPRECATED") {
        if args.verbose {
            println!("Deprecated CWEs cannot be scored.");
        }
        return Ok(());
    }

    // ROUND 1: Direct NVD Scores
    if args.verbose {
        println!("Starting Round 1 Scoring.");
    }

    // ROUND 1.1: Direct CVSS 4.0 scores
    // Find direct instances of this CWE in the Vulnerability table

    let mut cves = CvePool::default();
    cves.extend(get_cve_data_by_weakness(conn, 4, details.id)?);

    if args.verbose {
        println!("1.1: Found {} CVSS 4.0 CVEs.", cves.len());
    }

    // ROUND 1.2: Conversion of direct CVSS 3.0 and 3.1 scores
    if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
        let tmp_cves = get_cve_data_by_weakness(conn, 3, details.id)?;

        if args.verbose {
            println!("1.2: Found {} CVSS 3 and 3.1 CVEs.", tmp_cves.len());
        }
        cves.extend(tmp_cves);
    }

    // ROUND 1.3: Conversion of direct CVSS 2.0 scores
    if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
        let tmp_cves = get_cve_data_by_weakness(conn, 2, details.id)?;
        if args.verbose {
            println!("1.3: Found {} CVSS 2.0 CVEs.", tmp_cves.len());
        }
        cves.extend(tmp_cves);
    }

    let direct_count = cves.len();

    // Round 1 already consumed the starting CWE. Do not revisit it through a
    // cycle or as its own sibling when traversing the ancestor generations.
    let mut processed_cwes = HashSet::from([details.id]);

    // ROUND 2: Progeny CWEs of View 1000
    // Iterate one generation at a time until there are enough CVEs to score.
    if cves.len() < MINIMUM_CVES_TO_SCORE {
        if args.verbose {
            println!("Starting Round 2 Scoring.");
        }
        let mut next_generation_cwes: Vec<u32> = get_child_cwes(conn, details.id, 1000)?;
        next_generation_cwes.sort_unstable();
        next_generation_cwes.dedup();
        next_generation_cwes.retain(|x| !processed_cwes.contains(x));

        while !next_generation_cwes.is_empty() {
            // ROUND 2.1: Child CWEs of View 1000 CVSS 4.0 scores
            for child in &next_generation_cwes {
                let tmp_cves = get_cve_data_by_weakness(conn, 4, *child)?;
                if args.verbose {
                    println!(
                        "2.1: Found {} CVSS 4.0 CVEs. Source CWE-{child}",
                        tmp_cves.len()
                    );
                }
                cves.extend(tmp_cves);
            }

            if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
                // ROUND 2.2: Child CWEs of View 1000 CVSS 3.1 and 3.0 scores
                for child in &next_generation_cwes {
                    let tmp_cves = get_cve_data_by_weakness(conn, 3, *child)?;
                    if args.verbose {
                        println!(
                            "2.2: Found {} CVSS 3.0 and 3.1 CVEs. Source CWE-{child}",
                            tmp_cves.len()
                        );
                    }
                    cves.extend(tmp_cves);
                }
            }

            if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
                // ROUND 2.3: Child CWEs of View 1000 CVSS 2 scores
                for child in &next_generation_cwes {
                    let tmp_cves = get_cve_data_by_weakness(conn, 2, *child)?;
                    if args.verbose {
                        println!(
                            "2.3: Found {} CVSS 2 CVEs. Source CWE-{child}",
                            tmp_cves.len()
                        );
                    }
                    cves.extend(tmp_cves);
                }
            }

            // Iterate the next round of children if there are any
            processed_cwes.extend(next_generation_cwes.clone());
            if cves.len() < MINIMUM_CVES_TO_SCORE {
                let mut tmp_next_generation_cwes: Vec<u32> = Vec::new();
                for n in &next_generation_cwes {
                    let child_cwes: Vec<u32> = get_child_cwes(conn, *n, 1000)?;
                    tmp_next_generation_cwes.extend(child_cwes);
                }
                tmp_next_generation_cwes.sort_unstable();
                tmp_next_generation_cwes.dedup();
                tmp_next_generation_cwes.retain(|x| !processed_cwes.contains(x));
                next_generation_cwes = tmp_next_generation_cwes;
            } else {
                next_generation_cwes.clear();
            }
        }
    }

    // ROUND 3: Ancestor and Cousin CWEs of View 1000.
    // For each ancestor generation: process the ancestors themselves (steps
    // 3.1-3.3); if still short of MINIMUM_CVES_TO_SCORE, process those
    // ancestors' children (cousins of the original CWE) at steps 3.4-3.6.
    // Then iterate one generation deeper.
    if cves.len() < MINIMUM_CVES_TO_SCORE {
        if args.verbose {
            println!("Starting Round 3 Scoring.");
        }
        let mut prev_generation_cwes: Vec<u32> = get_parent_cwes(conn, details.id, 1000)?;
        prev_generation_cwes.sort_unstable();
        prev_generation_cwes.dedup();
        prev_generation_cwes.retain(|x| !processed_cwes.contains(x));

        while !prev_generation_cwes.is_empty() {
            // ROUND 3.1: Parent/Ancestor CWEs of View 1000 CVSS 4.0 scores
            for parent in &prev_generation_cwes {
                let tmp_cves = get_cve_data_by_weakness(conn, 4, *parent)?;
                if args.verbose {
                    println!(
                        "3.1: Found {} CVSS 4.0 CVEs. Source CWE-{parent}",
                        tmp_cves.len()
                    );
                }
                cves.extend(tmp_cves);
            }

            if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
                // ROUND 3.2: Parent/Ancestor CWEs of View 1000 CVSS 3.1 and 3.0 scores
                for parent in &prev_generation_cwes {
                    let tmp_cves = get_cve_data_by_weakness(conn, 3, *parent)?;
                    if args.verbose {
                        println!(
                            "3.2: Found {} CVSS 3.0 and 3.1 CVEs. Source CWE-{parent}",
                            tmp_cves.len()
                        );
                    }
                    cves.extend(tmp_cves);
                }
            }

            if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
                // ROUND 3.3: Parent/Ancestor CWEs of View 1000 CVSS 2 scores
                for parent in &prev_generation_cwes {
                    let tmp_cves = get_cve_data_by_weakness(conn, 2, *parent)?;
                    if args.verbose {
                        println!(
                            "3.3: Found {} CVSS 2 CVEs. Source CWE-{parent}",
                            tmp_cves.len()
                        );
                    }
                    cves.extend(tmp_cves);
                }
            }

            processed_cwes.extend(prev_generation_cwes.clone());

            if cves.len() < MINIMUM_CVES_TO_SCORE {
                let mut sibling_cwes: Vec<u32> = Vec::new();
                // ROUND 3.4: Cousin CWEs of View 1000 CVSS 4.0 scores
                for parent in &prev_generation_cwes {
                    sibling_cwes.extend(get_child_cwes(conn, *parent, 1000)?);
                    sibling_cwes.sort_unstable();
                    sibling_cwes.dedup();
                    sibling_cwes.retain(|x| !processed_cwes.contains(x));
                }

                processed_cwes.extend(sibling_cwes.clone());

                for sibling in &sibling_cwes {
                    let tmp_cves = get_cve_data_by_weakness(conn, 4, *sibling)?;
                    if args.verbose {
                        println!(
                            "3.4: Found {} CVSS 4.0 CVEs. Source CWE-{sibling}",
                            tmp_cves.len()
                        );
                    }
                    cves.extend(tmp_cves);
                }

                if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
                    // ROUND 3.5: Cousin CWEs of View 1000 CVSS 3.0 and 3.1 scores
                    for sibling in &sibling_cwes {
                        let tmp_cves = get_cve_data_by_weakness(conn, 3, *sibling)?;
                        if args.verbose {
                            println!(
                                "3.5: Found {} CVSS 3.0 and 3.1 CVEs. Source CWE-{sibling}",
                                tmp_cves.len()
                            );
                        }
                        cves.extend(tmp_cves);
                    }
                }

                if cves.len() < MINIMUM_CVES_TO_COMPLETE_ROUND {
                    // ROUND 3.6: Cousin CWEs of View 1000 CVSS 2.0 scores
                    for sibling in sibling_cwes {
                        let tmp_cves = get_cve_data_by_weakness(conn, 2, sibling)?;
                        if args.verbose {
                            println!(
                                "3.6: Found {} CVSS 2.0 CVEs. Source CWE-{sibling}",
                                tmp_cves.len()
                            );
                        }
                        cves.extend(tmp_cves);
                    }
                }
            }

            // Iterate the next round of ancestors if there are any
            if cves.len() < MINIMUM_CVES_TO_SCORE {
                let mut tmp_prev_generation_cwes: Vec<u32> = Vec::new();
                for p in &prev_generation_cwes {
                    let parent_cwes: Vec<u32> = get_parent_cwes(conn, *p, 1000)?;
                    tmp_prev_generation_cwes.extend(parent_cwes);
                }
                tmp_prev_generation_cwes.sort_unstable();
                tmp_prev_generation_cwes.dedup();
                tmp_prev_generation_cwes.retain(|x| !processed_cwes.contains(x));
                prev_generation_cwes = tmp_prev_generation_cwes;
            } else {
                prev_generation_cwes.clear();
            }
        }
    }

    if cves.len() < MINIMUM_CVES_TO_SCORE {
        if args.verbose {
            println!("Unable to score with fewer than {MINIMUM_CVES_TO_SCORE} CVEs.");
        } else {
            write_score_record(Some(details), "N/A", 0.0)?;
        }
        return Ok(());
    }

    if args.verbose {
        println!("Scoring with {} CVEs in memory.", cves.len());
        if direct_count < MINIMUM_CVES_TO_SCORE {
            println!(
                "Only {direct_count} direct CVEs for CWE-{}. Check whether the {} CVEs from related weaknesses apply to this finding.",
                details.id,
                cves.len() - direct_count
            );
        }
        // List CVEs used in scoring
        let mut tmp_cves: Vec<_> = cves.keys().collect();
        tmp_cves.sort();
        for cve in &tmp_cves {
            println!("CVE: {cve}");
        }
    }

    let metrics = BaseMetrics {
        attack_vector: mode(
            cves.values().map(|c| c.attack_vector.clone()),
            vec![
                "NETWORK".to_string(),
                "ADJACENT".to_string(),
                "LOCAL".to_string(),
                "PHYSICAL".to_string(),
            ],
        ),
        attack_complexity: mode(
            cves.values().map(|c| c.attack_complexity.clone()),
            vec!["LOW".to_string(), "HIGH".to_string()],
        ),
        attack_requirements: mode(
            cves.values().map(|c| c.attack_requirements.clone()),
            vec!["NONE".to_string(), "PRESENT".to_string()],
        ),
        privileges_required: mode(
            cves.values().map(|c| c.privileges_required.clone()),
            vec!["NONE".to_string(), "LOW".to_string(), "HIGH".to_string()],
        ),
        user_interaction: mode(
            cves.values().map(|c| c.user_interaction.clone()),
            vec![
                "NONE".to_string(),
                "PASSIVE".to_string(),
                "ACTIVE".to_string(),
            ],
        ),
        vuln_confidentiality_impact: mean_impact(
            cves.values().map(|c| c.vuln_confidentiality_impact.clone()),
            details.confidentiality,
        ),
        vuln_integrity_impact: mean_impact(
            cves.values().map(|c| c.vuln_integrity_impact.clone()),
            details.integrity,
        ),
        vuln_availability_impact: mean_impact(
            cves.values().map(|c| c.vuln_availability_impact.clone()),
            details.availability,
        ),
        sub_confidentiality_impact: mean_impact(
            cves.values().map(|c| c.sub_confidentiality_impact.clone()),
            true,
        ),
        sub_integrity_impact: mean_impact(
            cves.values().map(|c| c.sub_integrity_impact.clone()),
            true,
        ),
        sub_availability_impact: mean_impact(
            cves.values().map(|c| c.sub_availability_impact.clone()),
            true,
        ),
    };

    if args.verbose {
        println!("\nCVSS base metrics (modes and categorical means):");
        println!("  Attack Vector: {}", metrics.attack_vector);
        println!("  Attack Complexity: {}", metrics.attack_complexity);
        println!("  Attack Requirements: {}", metrics.attack_requirements);
        println!("  Privileges Required: {}", metrics.privileges_required);
        println!("  User Interaction: {}", metrics.user_interaction);
        println!(
            "  Vulnerable Confidentiality Impact: {}",
            metrics.vuln_confidentiality_impact
        );
        println!(
            "  Vulnerable Integrity Impact: {}",
            metrics.vuln_integrity_impact
        );
        println!(
            "  Vulnerable Availability Impact: {}",
            metrics.vuln_availability_impact
        );
        println!(
            "  Subsystem Confidentiality Impact: {}",
            metrics.sub_confidentiality_impact
        );
        println!(
            "  Subsystem Integrity Impact: {}",
            metrics.sub_integrity_impact
        );
        println!(
            "  Subsystem Availability Impact: {}",
            metrics.sub_availability_impact
        );
    }
    let vector_string = metrics.vector()?;

    if args.verbose {
        if [
            &metrics.vuln_confidentiality_impact,
            &metrics.vuln_integrity_impact,
            &metrics.vuln_availability_impact,
            &metrics.sub_confidentiality_impact,
            &metrics.sub_integrity_impact,
            &metrics.sub_availability_impact,
        ]
        .iter()
        .all(|impact| impact.as_str() == "NONE")
        {
            if details.confidentiality || details.integrity || details.availability {
                println!(
                    "All applicable impact means fell below 0.33. Review the selected CVEs before using this zero estimate."
                );
            } else {
                println!(
                    "The declared scopes enable no vulnerable-system impacts. Review the catalog scopes before using this zero estimate."
                );
            }
        }
        println!("Scoring VS: {vector_string}");
        println!("Abstraction: {}", details.abstraction);
        score_from_vector(&vector_string, args)?;
    } else {
        write_score_record(Some(details), &vector_string, score_value(&vector_string)?)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|&x| x.to_string()).collect()
    }

    fn iter(v: &[&str]) -> std::vec::IntoIter<String> {
        s(v).into_iter()
    }

    #[test]
    fn scoring_hierarchy_only_follows_child_of_in_the_requested_view() {
        let conn = Connection::open_in_memory().unwrap();
        stitch::db::apply_schema(&conn).unwrap();
        for id in [1, 2, 3, 4, 5, 6, 7, 1000, 1003] {
            conn.execute(
                "INSERT INTO Weakness (id, name, abstraction) VALUES (?1, 'Test', 'Base')",
                [id],
            )
            .unwrap();
        }
        conn.execute_batch(
            "INSERT INTO WeaknessRelationship (source_id, target_id, nature, view_id) VALUES
            (1, 2, 'ChildOf', 1000), (7, 1, 'ChildOf', 1000),
            (1, 3, 'Overlaps', 1000), (3, 1, 'Overlaps', 1000),
            (1, 4, 'CanPrecede', 1000), (1, 5, 'PeerOf', 1000),
            (5, 1, 'PeerOf', 1000), (1, 6, 'ChildOf', 1003);",
        )
        .unwrap();
        assert_eq!(get_parent_cwes(&conn, 1, 1000).unwrap(), vec![2]);
        assert_eq!(get_child_cwes(&conn, 1, 1000).unwrap(), vec![7]);
        assert_eq!(get_child_cwes(&conn, 2, 1000).unwrap(), vec![1]);
        assert_eq!(get_parent_cwes(&conn, 1, 1003).unwrap(), vec![6]);
    }

    #[test]
    fn mode_empty_iterator_with_tiebreak_returns_first_list_element() {
        let res = mode(iter(&[]), s(&["A", "B", "C"]));
        assert_eq!(res, "A");
    }

    #[test]
    fn mode_clear_single_mode_returned() {
        let res = mode(
            iter(&["NETWORK", "NETWORK", "LOCAL"]),
            s(&["NETWORK", "LOCAL"]),
        );
        assert_eq!(res, "NETWORK");
    }

    #[test]
    fn mode_tied_resolves_via_tiebreak_order() {
        // Both NETWORK and LOCAL appear twice. Tie-break list says LOCAL wins.
        let res = mode(
            iter(&["NETWORK", "LOCAL", "NETWORK", "LOCAL"]),
            s(&["LOCAL", "NETWORK"]),
        );
        assert_eq!(res, "LOCAL");
    }

    #[test]
    fn mean_impact_affects_false_returns_none() {
        let res = mean_impact(iter(&["HIGH", "HIGH", "HIGH"]), false);
        assert_eq!(res, "NONE");
    }

    #[test]
    fn mean_impact_empty_iterator_returns_none() {
        let res = mean_impact(iter(&[]), true);
        assert_eq!(res, "NONE");
    }

    #[test]
    fn mean_impact_all_none_returns_none() {
        let res = mean_impact(iter(&["NONE", "NONE", "NONE"]), true);
        assert_eq!(res, "NONE");
    }

    #[test]
    fn mean_impact_mostly_high_returns_high() {
        let res = mean_impact(iter(&["HIGH", "HIGH", "HIGH", "LOW"]), true);
        // (3+3+3+1)/4 = 2.5 → HIGH
        assert_eq!(res, "HIGH");
    }

    #[test]
    fn mean_impact_threshold_boundaries() {
        // avg = 1/3 ≈ 0.3333 → not less than 0.33, so LOW
        assert_eq!(mean_impact(iter(&["LOW", "NONE", "NONE"]), true), "LOW");
        // avg = 0/3 = 0 → NONE
        assert_eq!(mean_impact(iter(&["NONE", "NONE", "NONE"]), true), "NONE");
        // avg = 2.0 exactly → HIGH (the threshold is < 2.0 → LOW)
        assert_eq!(mean_impact(iter(&["HIGH", "LOW"]), true), "HIGH");
        // avg = (3+1+1)/3 ≈ 1.667 → LOW
        assert_eq!(mean_impact(iter(&["HIGH", "LOW", "LOW"]), true), "LOW");
    }

    #[test]
    fn map_metric_attack_vector_values() {
        assert_eq!(map_metric("NETWORK").unwrap(), "N");
        assert_eq!(map_metric("ADJACENT").unwrap(), "A");
        assert_eq!(map_metric("LOCAL").unwrap(), "L");
        assert_eq!(map_metric("PHYSICAL").unwrap(), "P");
    }

    #[test]
    fn map_metric_dual_meaning_letters() {
        // HIGH and LOW are shared between AC, PR, and impacts.
        assert_eq!(map_metric("HIGH").unwrap(), "H");
        assert_eq!(map_metric("LOW").unwrap(), "L");
        // PRESENT vs NONE for AT.
        assert_eq!(map_metric("PRESENT").unwrap(), "P");
        assert_eq!(map_metric("NONE").unwrap(), "N");
        // ACTIVE/PASSIVE for UI.
        assert_eq!(map_metric("ACTIVE").unwrap(), "A");
        assert_eq!(map_metric("PASSIVE").unwrap(), "P");
    }

    #[test]
    fn map_metric_provider_urgency_passes_through() {
        assert_eq!(map_metric("RED").unwrap(), "RED");
        assert_eq!(map_metric("AMBER").unwrap(), "AMBER");
        assert_eq!(map_metric("GREEN").unwrap(), "GREEN");
        assert_eq!(map_metric("CLEAR").unwrap(), "CLEAR");
    }

    #[test]
    fn map_metric_unknown_errors() {
        assert!(map_metric("UNKNOWN_VALUE").is_err());
        assert!(map_metric("").is_err());
    }

    #[test]
    fn current_cvss_crate_scores_v3_and_v4_vectors() {
        assert_eq!(
            score_value("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").unwrap(),
            9.8
        );
        assert_eq!(
            score_value("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H").unwrap(),
            10.0
        );
    }

    #[test]
    fn rmf_control_identifiers_are_validated() {
        assert!(valid_control_id("AC-1"));
        assert!(valid_control_id("AC-2(3)"));
        assert!(!valid_control_id(""));
        assert!(!valid_control_id("AC-"));
        assert!(!valid_control_id("AC-2()"));
        assert!(!valid_control_id("AC-2(3)junk"));
    }

    #[test]
    fn csv_output_quotes_and_neutralizes_spreadsheet_formulas() {
        let fields = vec![
            "=1+1".to_string(),
            "+cmd".to_string(),
            "safe, with comma".to_string(),
            "\n=cmd".to_string(),
        ];
        let mut output = Vec::new();
        write_csv_fields(&mut output, &fields).unwrap();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(
            text,
            "\"'=1+1\",\"'+cmd\",\"safe, with comma\",\"'\n=cmd\"\r\n"
        );
    }
}
