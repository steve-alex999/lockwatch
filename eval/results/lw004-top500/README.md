# Synthetic fixtures and top 500 with the LW004 change (Dec 10, 2026)

`eval/run_eval.sh` with `LOCKWATCH_BIN` set to a Linux build of branch
`install-network-tools`, run in the `lockwatch-malware-eval` container. Compare
with `../summary.md` (v0.1.0, Oct 11, 2026).

- Top 500: the same 2 false alarms as v0.1.0 (esbuild and pnpm); no new ones.
  pnpm scores 87 instead of 90 because LW009 (version published very recently)
  fired in October and no longer does.
- Synthetic fixtures: LW004 now also fires on the four malicious fixtures whose
  install scripts run curl or wget, so `fixtures/packages/expected.json` lists
  it for them (LW004: 13 true positives, 0 false negatives).
- Ignore the performance section here: it was measured on a 4-CPU Colima VM on
  a laptop while another container was running. The README keeps the Oct 11
  numbers from a 4-CPU Xeon.
