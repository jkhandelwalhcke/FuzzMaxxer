# Problem statement alignment

The reviewed documents are `problem_statement.pdf` (official requirements), `Final_Pipeline.pdf` (team architecture and contracts), and `triage_plan.pdf` (revised Stage 3 specification). The official deadline shown is 6 December 2026 EOD. The PS requires an offline prototype, a 2–4 page technical note, findings or quantified negative results, a short live demo, and a constraints declaration.

| Constraint | Stage 3 coverage | Remaining competition evidence |
| --- | --- | --- |
| Genuine novelty | Candidate policy and ablation documented. | Rule out close prior art and validate material novelty. |
| Baseline improvement | Grouping methods and per-campaign diagnostic counters. | Same firmware, shared budgets and seeds, and a reproduced AFL++ QEMU baseline. |
| Commodity footprint | Single-process triage and bounded diagnostic budgets. | Integrated executions/sec, memory, and cost to first finding. |
| Offline operation | Source-based Python entry point, local SQLite, and isolated offline verification. | Full image-to-report Docker run on the judging workstation. |
| Closed-source and binary-only | Module identity, optional mappings and diagnostic coverage. | Organizer firmware extraction, harness integration, and measured evidence collection. |
| Evidence over crashes | Qualifying archived observations, group decisions, uncertainty, and private reports. | Real target finding evidence and competition reproduction artifacts. |
| Authorized and defensive | Offline processing of supplied evidence and coordinated-disclosure packaging. | Controlled access to the team's actual evidence and disclosure process. |

Any organizer finding claim needs the supporting evidence required by the PS. [Integration](INTEGRATION.md) · [Design](DESIGN.md) · [Evaluation](EVALUATION.md)
