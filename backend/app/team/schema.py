"""Added to a new copy only. The older reader must never mount this DB."""

SCHEMA = """
CREATE TABLE team_meta(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, mac TEXT NOT NULL);
CREATE TABLE team_head(id INTEGER PRIMARY KEY CHECK(id=1), seq INTEGER NOT NULL, hash TEXT NOT NULL, mac TEXT NOT NULL);
CREATE TABLE team_audit(seq INTEGER PRIMARY KEY, flow_id TEXT, body TEXT NOT NULL, mac TEXT NOT NULL);
CREATE INDEX team_flow_audit ON team_audit(flow_id,seq);
CREATE TRIGGER team_no_edit BEFORE UPDATE ON team_audit BEGIN SELECT RAISE(ABORT,'append only'); END;
CREATE TRIGGER team_no_delete BEFORE DELETE ON team_audit BEGIN SELECT RAISE(ABORT,'append only'); END;

CREATE TABLE team_people(name TEXT PRIMARY KEY, body TEXT NOT NULL, mac TEXT NOT NULL);
CREATE TABLE team_sessions(token_hash TEXT PRIMARY KEY, person TEXT NOT NULL REFERENCES team_people(name),
    sid TEXT UNIQUE NOT NULL, body TEXT NOT NULL, mac TEXT NOT NULL);
CREATE INDEX team_sessions_person ON team_sessions(person);
CREATE TABLE team_attempts(bucket TEXT PRIMARY KEY, expires INTEGER NOT NULL, attempts INTEGER NOT NULL);
CREATE INDEX team_attempts_expiry ON team_attempts(expires);

CREATE TABLE team_reviews(seq INTEGER PRIMARY KEY REFERENCES incident_triage_log(seq),
    incident TEXT NOT NULL, body TEXT NOT NULL, mac TEXT NOT NULL);
CREATE TABLE team_plans(id TEXT PRIMARY KEY, incident TEXT NOT NULL, applicant TEXT NOT NULL REFERENCES team_people(name),
    idem TEXT NOT NULL, ticket_ref TEXT UNIQUE NOT NULL, state TEXT NOT NULL,
    expires INTEGER NOT NULL, body TEXT NOT NULL, mac TEXT NOT NULL,
    UNIQUE(applicant,idem));
CREATE UNIQUE INDEX team_one_active ON team_plans(incident) WHERE state IN ('pending','approved');
CREATE INDEX team_expiry ON team_plans(state,expires);
CREATE TABLE team_work(collection TEXT NOT NULL, id TEXT NOT NULL, body TEXT NOT NULL, mac TEXT NOT NULL,
    PRIMARY KEY(collection,id));
CREATE TABLE team_simulation(incident TEXT PRIMARY KEY, label TEXT NOT NULL, mac TEXT NOT NULL);
CREATE TABLE team_settings(id INTEGER PRIMARY KEY CHECK(id=1), body TEXT NOT NULL, mac TEXT NOT NULL);
"""
