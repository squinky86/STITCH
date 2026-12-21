use std::{collections::BTreeSet, io::Read, path::Path, process::Command};

use rusqlite::{Connection, params, types::Value};
use stitch::{
    cwe::import_cwe_xml,
    db::{apply_schema, create_database},
    stig::import_stig_xml,
    stigwe::import_stigwe_yaml,
};

// Directional defaults from the pinned STIGWE CWE 5.1 mappings.
const CWE_DEFAULTS: &[(u32, &str)] = &[
    (20, "SV-222609"),
    (354, "SV-222509"),
    (1461, "SV-222648"),
    (1462, "SV-222580"),
    (1463, "SV-222389"),
    (1464, "SV-222549"),
    (1465, "SV-222578"),
    (1466, "SV-222520"),
    (1467, "SV-222582"),
    (1469, "SV-222400"),
    (1470, "SV-222556"),
    (1471, "SV-222605"),
    (1472, "SV-222545"),
    (1473, "SV-222553"),
    (1474, "SV-222605"),
    (1475, "SV-222395"),
    (1476, "SV-222667"),
    (1478, "SV-222606"),
];

const STIG_DEFAULTS: &[(&str, u32)] = &[
    ("SV-222389", 1463),
    ("SV-222390", 1463),
    ("SV-222391", 1464),
    ("SV-222392", 223),
    ("SV-222400", 1469),
    ("SV-222403", 1472),
    ("SV-222404", 1472),
    ("SV-222549", 1464),
    ("SV-222564", 1464),
    ("SV-222566", 1463),
    ("SV-222568", 404),
    ("SV-222578", 1465),
    ("SV-222582", 1467),
    ("SV-222606", 20),
    ("SV-222609", 20),
    ("SV-222627", 1188),
    ("SV-222645", 353),
];

fn check_mappings(conn: &Connection, cwe_defaults: &[(u32, &str)], stig_defaults: &[(&str, u32)]) {
    for (cwe, stig) in cwe_defaults {
        let actual: String = conn
            .query_row(
                "SELECT s.DISAId FROM Weakness w JOIN STIGCheck s ON s.id = w.STIGCheckId WHERE w.id = ?1",
                [cwe], |row| row.get(0),
            ).unwrap();
        assert!(
            actual.starts_with(&format!("{stig}r")),
            "CWE-{cwe}: {actual}"
        );
    }
    for (stig, cwe) in stig_defaults {
        let actual: u32 = conn
            .query_row(
                "SELECT CWEId FROM STIGCheck WHERE DISAId LIKE ?1",
                [format!("{stig}r%")],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(actual, *cwe, "{stig}");
    }
    assert_eq!(
        conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |row| {
            row.get::<_, u32>(0)
        })
        .unwrap(),
        0
    );
}

fn score(db: &Path, identifier: &str, verbose: bool) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_stitch-score"));
    command.arg("--db").arg(db).arg(identifier);
    if verbose {
        command.arg("--verbose");
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{identifier}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn insert_scored_cves(conn: &Connection, weakness_id: u32) {
    let columns: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('Vulnerability') WHERE type = 'TEXT'")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap();
    for n in 1..=5 {
        let values: Vec<Value> = columns
            .iter()
            .map(|name| {
                Value::Text(match name.as_str() {
                    "NVDId" => format!("CVE-2026-{weakness_id:04}{n}"),
                    "attackVector" => "NETWORK".into(),
                    "attackComplexity" => "LOW".into(),
                    "attackRequirements"
                    | "privilegesRequired"
                    | "userInteraction"
                    | "subConfidentialityImpact"
                    | "subIntegrityImpact"
                    | "subAvailabilityImpact" => "NONE".into(),
                    "vulnConfidentialityImpact"
                    | "vulnIntegrityImpact"
                    | "vulnAvailabilityImpact" => "HIGH".into(),
                    _ => "NOT_DEFINED".into(),
                })
            })
            .collect();
        let sql = format!(
            "INSERT INTO Vulnerability ({}, scoreVersion) VALUES ({}, 4)",
            columns.join(","),
            vec!["?"; columns.len()].join(",")
        );
        conn.execute(&sql, rusqlite::params_from_iter(values))
            .unwrap();
        conn.execute(
            "INSERT INTO MapVulnerabilityWeakness (VulnerabilityId, WeaknessId) VALUES (?1, ?2)",
            params![conn.last_insert_rowid(), weakness_id],
        )
        .unwrap();
    }
}

#[test]
fn cwe_v51_mappings_and_scoring_work_together() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cwe5.db");
    let build = create_database(db.to_str().unwrap()).unwrap();
    let conn = build.connection();
    import_cwe_xml(include_str!("fixtures/cwe_v5_excerpt.xml"), conn, false).unwrap();

    conn.execute_batch("INSERT INTO STIG (id, title) VALUES (1, 'Fixture');
        INSERT INTO RMFFamily (id, abbr, name) VALUES (1, 'AC', 'Fixture');
        INSERT INTO RMFControl (id, RMFFamilyId, number, name, description) VALUES (1, 1, 'AC-12', 'Fixture', 'Fixture');
        INSERT INTO RMFCCI (id, RMFControlId, definition) VALUES (1, 1, 'Fixture');").unwrap();
    // A rule with a longer numerical ID must not match SV-222606.
    conn.execute("INSERT INTO STIGCheck (STIGId, DISAId, Severity) VALUES (1, 'SV-2226060r1_rule', 'medium')", []).unwrap();
    let stigs: BTreeSet<_> = CWE_DEFAULTS
        .iter()
        .map(|(_, stig)| stig)
        .chain(STIG_DEFAULTS.iter().map(|(stig, _)| stig))
        .collect();
    for stig in stigs {
        conn.execute(
            "INSERT INTO STIGCheck (STIGId, DISAId, Severity) VALUES (1, ?1, 'medium')",
            [format!("{stig}r1_rule")],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO MapSTIGCheckCCI (STIGCheckId, CCIId) VALUES (?1, 1)",
            [conn.last_insert_rowid()],
        )
        .unwrap();
    }
    import_stigwe_yaml(include_str!("fixtures/stigwe_cwe_v5_excerpt.yaml"), conn).unwrap();
    check_v51(conn);
    assert!(
        conn.query_row(
            "SELECT CWEId IS NULL FROM STIGCheck WHERE DISAId = 'SV-2226060r1_rule'",
            [],
            |row| row.get::<_, bool>(0)
        )
        .unwrap()
    );

    // Only the source parents supply evidence. No direct CVEs are needed.
    for parent in [664, 732, 668, 1462] {
        insert_scored_cves(conn, parent);
    }
    build.publish().unwrap();

    let cwe = score(&db, "CWE-1463", false);
    assert_eq!(cwe, score(&db, "SV-222389", false));
    let record = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(cwe.as_bytes())
        .records()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(&record[0], "1463");
    assert_eq!(
        &record[3],
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"
    );
    assert!(record[8].parse::<f64>().unwrap() > 0.0);
    assert!(score(&db, "CWE-1464", false).contains("/VC:H/VI:H/VA:N/"));
    assert!(score(&db, "CWE-378", false).contains("/VC:H/VI:H/VA:H/"));
    assert!(score(&db, "CWE-379", false).contains("/VC:H/VI:N/VA:N/"));
    assert!(score(&db, "CWE-1463", true).contains("3.1: Found 5 CVSS 4.0 CVEs."));
    assert!(score(&db, "CWE-613", true).contains("Deprecated CWEs cannot be scored."));
    assert!(score(&db, "CWE-1451", true).contains("Groupings cannot be scored."));
    assert!(score(&db, "CWE-1468", true).contains("Views cannot be scored."));

    let output = score(&db, "CWES", false);
    let records = csv::Reader::from_reader(output.as_bytes())
        .records()
        .collect::<csv::Result<Vec<_>>>()
        .unwrap();
    assert_eq!(records.len(), 39);
    assert!(records.iter().all(|r| !matches!(
        &r[0],
        "377" | "613" | "1000" | "1003" | "1451" | "1468" | "1477"
    )));
    let persistence = records.iter().find(|r| &r[0] == "1478").unwrap();
    assert_eq!(&persistence[4], "SV-222606r1_rule");
    assert_eq!(
        &persistence[3],
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    );
    assert_eq!(&persistence[8], "9.3");
    assert!(score(&db, "CWE-1477", true).contains("Views cannot be scored."));
    // CWE-1478 maps to this rule, but is secondary in the reverse direction.
    let rule = score(&db, "SV-222606r1_rule", false);
    assert!(rule.starts_with("\"20\","));
    assert!(rule.contains("SV-222606r1_rule"));
}

fn check_v51(conn: &Connection) {
    // Each weakness must have exactly its published View 1000 parent.
    for (child, expected) in [(378, 732), (379, 668), (1478, 664)] {
        let parents = conn
            .prepare(
                "SELECT target_id FROM WeaknessRelationship
             WHERE source_id = ?1 AND nature = 'ChildOf' AND view_id = 1000",
            )
            .unwrap()
            .query_map([child], |row| row.get::<_, u32>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(parents, [expected], "CWE-{child}");
    }
    for (id, expected) in [(1464, (true, true, false)), (1478, (true, true, true))] {
        let impacts: (bool, bool, bool) = conn
            .query_row(
                "SELECT confidentiality, integrity, availability FROM Weakness WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(impacts, expected, "CWE-{id}");
    }
    check_mappings(conn, CWE_DEFAULTS, STIG_DEFAULTS);
}

fn zip_xml(path: &str) -> String {
    let mut archive = zip::ZipArchive::new(std::fs::File::open(path).unwrap()).unwrap();
    let name = archive
        .file_names()
        .map(Result::unwrap)
        .find(|name| name.ends_with(".xml"))
        .unwrap()
        .into_owned();
    let mut xml = String::new();
    archive
        .by_name(&name)
        .unwrap()
        .read_to_string(&mut xml)
        .unwrap();
    xml
}

#[test]
#[ignore = "requires STITCH_CWE_V5_ZIP, STITCH_ASD_V6R5_ZIP, and STITCH_STIGWE_YAML"]
fn full_cwe_v5_and_stigwe_catalogs() {
    let cwe = zip_xml(&std::env::var("STITCH_CWE_V5_ZIP").unwrap());
    let stig = zip_xml(&std::env::var("STITCH_ASD_V6R5_ZIP").unwrap());
    let mappings = std::fs::read_to_string(std::env::var("STITCH_STIGWE_YAML").unwrap()).unwrap();
    let conn = Connection::open_in_memory().unwrap();
    apply_schema(&conn).unwrap();
    import_cwe_xml(&cwe, &conn, false).unwrap();
    import_stig_xml(stig.as_bytes(), &conn).unwrap();
    import_stigwe_yaml(&mappings, &conn).unwrap();
    check_v51(&conn);
    check_mappings(
        &conn,
        &[],
        &[
            ("SV-222501", 284),
            ("SV-222502", 284),
            ("SV-222503", 284),
            ("SV-222504", 284),
            ("SV-222505", 284),
            ("SV-222535", 284),
            ("SV-222551", 522),
            ("SV-222552", 287),
            ("SV-222553", 299),
            ("SV-222567", 362),
            ("SV-222647", 636),
            ("SV-222661", 286),
            ("SV-222662", 1393),
            ("SV-222665", 1177),
        ],
    );
    let inactive: u32 = conn
        .query_row(
            "SELECT count(*) FROM STIGCheck s JOIN Weakness w ON s.CWEId = w.id
             WHERE w.view OR w.category OR w.name LIKE 'DEPRECATED%'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(inactive, 0);
    for (query, expected) in [
        ("SELECT count(*) FROM Weakness", 1479),
        ("SELECT count(*) FROM Weakness WHERE category = 1", 431),
        ("SELECT count(*) FROM Weakness WHERE view = 1", 63),
        (
            "SELECT count(*) FROM Weakness WHERE category = 0 AND view = 0 AND name NOT LIKE 'DEPRECATED%'",
            957,
        ),
        ("SELECT count(*) FROM WeaknessRelationship", 1630),
        (
            "SELECT count(*) FROM Weakness WHERE STIGCheckId IS NOT NULL",
            1262,
        ),
        ("SELECT count(*) FROM STIGCheck", 286),
        ("SELECT count(*) FROM STIGCheck WHERE CWEId IS NULL", 0),
        (
            "SELECT count(*) FROM Weakness WHERE category = 0 AND view = 0 AND name NOT LIKE 'DEPRECATED%' AND STIGCheckId IS NULL",
            0,
        ),
    ] {
        assert_eq!(
            conn.query_row(query, [], |row| row.get::<_, u32>(0))
                .unwrap(),
            expected,
            "{query}"
        );
    }
    let overlap: String = conn
        .query_row(
            "SELECT nature FROM WeaknessRelationship WHERE source_id = ?1 AND target_id = ?2",
            params![1476, 1264],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(overlap, "Overlaps");
}
