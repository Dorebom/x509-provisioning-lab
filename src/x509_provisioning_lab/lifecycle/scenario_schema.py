"""WS-05 append-only definitions, execution journal and transport receipts."""
DDL = (
    """CREATE TABLE public_calls(call_id TEXT PRIMARY KEY,lab TEXT NOT NULL,actor TEXT NOT NULL,key_hash TEXT NOT NULL,
        action TEXT NOT NULL,request_hash TEXT NOT NULL,created_at TEXT NOT NULL,
        UNIQUE(lab,actor,key_hash))""",
    """CREATE TABLE public_results(call_id TEXT PRIMARY KEY REFERENCES public_calls(call_id),
        response TEXT NOT NULL,finished_at TEXT NOT NULL)""",
    """CREATE TABLE lifecycle_scenarios(lab TEXT NOT NULL,scenario_id TEXT NOT NULL,actor TEXT NOT NULL,
        recipe TEXT NOT NULL,recipe_hash TEXT NOT NULL,created_at TEXT NOT NULL,PRIMARY KEY(lab,scenario_id))""",
    """CREATE TABLE lifecycle_runs(lab TEXT NOT NULL,run_id TEXT NOT NULL,scenario_id TEXT NOT NULL,actor TEXT NOT NULL,
        kind TEXT NOT NULL,logical TEXT NOT NULL,pins TEXT NOT NULL,created_at TEXT NOT NULL,
        PRIMARY KEY(lab,run_id),FOREIGN KEY(lab,scenario_id) REFERENCES lifecycle_scenarios(lab,scenario_id),
        FOREIGN KEY(lab,kind,logical) REFERENCES deployments(lab,kind,logical))""",
    """CREATE TABLE lifecycle_run_steps(lab TEXT NOT NULL,run_id TEXT NOT NULL,step INTEGER NOT NULL CHECK(step>=0 AND step<100),
        call_id TEXT NOT NULL UNIQUE REFERENCES public_calls(call_id),started_at TEXT NOT NULL,
        PRIMARY KEY(lab,run_id,step),FOREIGN KEY(lab,run_id) REFERENCES lifecycle_runs(lab,run_id))""",
    """CREATE TABLE lifecycle_step_results(lab TEXT NOT NULL,run_id TEXT NOT NULL,step INTEGER NOT NULL,
        result TEXT NOT NULL,finished_at TEXT NOT NULL,PRIMARY KEY(lab,run_id,step),
        FOREIGN KEY(lab,run_id,step) REFERENCES lifecycle_run_steps(lab,run_id,step))""",
) + tuple(f"CREATE TRIGGER {table}_no_{event.lower()} BEFORE {event} ON {table} BEGIN SELECT RAISE(ABORT,'immutable scenario journal'); END"
          for table in ('public_calls','public_results','lifecycle_scenarios','lifecycle_runs','lifecycle_run_steps','lifecycle_step_results') for event in ('UPDATE','DELETE'))
