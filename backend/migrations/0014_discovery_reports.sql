-- Topology discovery: the latest report of the network crawl (one row; a new
-- run replaces it). The crawl itself runs the net_topology playbook.
CREATE TABLE discovery_reports (
    id BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT NOT NULL,
    params JSONB NOT NULL,
    report JSONB NOT NULL
);
