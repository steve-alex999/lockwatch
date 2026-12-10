# Synthetic fixtures and top 500 with LW013 (Dec 10, 2026)

`eval/run_eval.sh` with `LOCKWATCH_BIN` set to a Linux build of branch
`entry-point-exfil` (LW013 as in commit `85f044a`), run in the
`lockwatch-malware-eval` container.

- Top 500: LW013 fires on no package; the same 2 false alarms as before
  (esbuild and pnpm).
- Synthetic fixtures: LW013 fires on the two malicious fixtures written for it
  (`lwfx-cli-beacon`, `lwfx-runtime-aws-reader`) and on no benign fixture.
- Ignore the performance section here: it was measured on a 4-CPU Colima VM on
  a laptop. The README keeps the Oct 11 numbers from a 4-CPU Xeon.
