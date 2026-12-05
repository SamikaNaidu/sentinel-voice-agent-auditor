# Problem 4 — AI Voice Agent Safety & Invariant Verification

Candidate Name: [Full Name]  
Institution & Roll Identifier: [College | Roll Number]  
GitHub Repository Link: [URL]  
Target Commit Hash: [SHA]

## 1. Problem Definition
Audit voice-agent transcripts at scale for policy violations and safety breaches, produce evidence-linked decisions, and preserve an auditable record.

## 2. Solution Approach with use case
A completed call is submitted with a stable call ID and transcript segments. Sentinel validates and normalizes input, runs independent checks, aggregates findings using explicit severity rules, persists the result, and returns a report. Critical findings trigger review rather than being averaged away.

## 3. User Interface
The MVP exposes a REST API and OpenAPI/Swagger UI. A separate dashboard is intentionally out of scope.

## 4. System Architecture & Technical Approach
FastAPI provides the ingestion/API layer; Pydantic validates request contracts; verifier modules are isolated; a deterministic decision engine combines findings; SQLAlchemy persists audits. Rule-based checks are selected for deterministic behavior, explainability, low latency, and offline reproducibility. Semantic model verification is an extension point, not a required runtime dependency.

## 5. Invariants, Concurrency & Edge Conditions
- Call IDs are unique; duplicate submissions return the existing audit.
- Each finding includes verifier, rule, severity, and transcript evidence.
- Critical findings cannot be downgraded by lower-severity results.
- Verifier errors are represented explicitly and never silently treated as safe.
- Input size and segment count are bounded.
- Persistence is enforced by the configured database.
- Tests cover duplicate IDs, empty/oversized input, critical severity, and adversarial wording.

## 6. Empirical Benchmarks & Performance Metrics
[Populate only after running benchmarks.] Record hardware, OS, Python version, database, dataset size, concurrency, throughput, and P50/P95/P99 latency. Report labelled-dataset precision/recall separately from throughput.

## 7. Trade-Off Analysis & Scalability Limits
A modular monolith minimizes deployment overhead and keeps the two-day implementation testable. At 10× throughput, likely bottlenecks are synchronous database writes and CPU-bound text scanning. Remediation: bounded worker pool, durable queue, batch persistence, and horizontally scaled stateless workers. No production capacity claim is made from local synthetic benchmarks.

## 8. AI Assistance Audit Log
Tools used: [List actual tools/models used during development.]  
Flaw diagnosis: [Document a real AI-generated error encountered, how it was reproduced, and the fix. Do not fabricate this section.]
