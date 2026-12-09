# Lab s06 worksheet

Give LedgerGate per-tool scopes and make it answer only for the signed-in customer. At the start tag two things are
missing for one tool: `list_transactions` needs no scope and shows any customer's account.

1. Fix the two `TODO(lab s06)` places: add `list_transactions` to the scope map (`NEEDED` in
   `src/main/java/labs/ledgergate/security/ToolScopes.java`) and filter its answer by the signed-in customer (`src/main/java/labs/ledgergate/tools/TransactionTools.java`,
   as `get_account` does). Check it with `./mvnw test -Dtest=LabWorksheetTest -Dlab=s06`.
2. Start the stack (`docker compose up -d --build`; Keycloak needs 20 to 40 seconds the first time).
3. Run the helper. It starts with the scopes the 401 names, and steps up when a 403 asks for more:

```
java labs/s06/Connect.java --tool make_payment
java labs/s06/Connect.java --tool make_payment --replay-as ada
java labs/s06/Connect.java --tool make_payment --replay-without-scope
java labs/s06/Connect.java --tool list_transactions --args '{"account_id": "A-2001"}'
```

Write what you observe into `answers.json` (numbers as numbers, text in quotes).

| Key | What to write |
|---|---|
| `pay_403_status` | The HTTP status of the first `make_payment` call (first run) |
| `pay_403_scope` | The `scope` in that response's `WWW-Authenticate` header |
| `step_up_union` | The scopes the helper asks for in its step-up (first run) |
| `ada_replay_code` | The error code Ada gets when she sends Dara's confirmation |
| `ada_replay_message` | The message of that error |
| `no_scope_retry_status` | The HTTP status when Dara sends her confirmation with a token that lacks `payments:write` |
| `dara_a2001_transactions` | What `list_transactions` answers for `A-2001` as Dara, after your fix. Start at the word `Unknown`; leave out anything before it |
