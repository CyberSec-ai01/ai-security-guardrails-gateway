# Security and privacy

Use synthetic prompts and records only. Keep the demo on loopback. Do not expose it through a public Gradio link. The user label is unverified. Local inference does not guarantee offline operation.

The gateway event stream excludes prompt text, tool arguments, user labels and response bodies. This guarantee applies only to the new gateway writer. Older logs, browser history, dependency diagnostics and analyst notes may still contain sensitive information.

New event files request owner-only access. Review existing file permissions and collector access separately. Archive legacy streams before mixing schemas. For a disposable lab, remove local events and evaluations after review. No automatic expiry is configured. Git ignore rules do not erase prior commits.

Report issues privately to the maintainer using GitHub private vulnerability reporting if enabled. Include the commit, environment and a synthetic reproduction. Keep real credentials, personal data and full logs out of public issues.
