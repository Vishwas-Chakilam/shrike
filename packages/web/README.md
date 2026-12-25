# shrike-web

The running application: sandbox, API, HTTP security and browser.

## Access rules between accounts

`access.control` asks for every GET endpoint signed out and as two test accounts, and shows who got an answer. It then
creates records as account A, in the sandbox only, and checks that account B is refused. Set both accounts in your own
`$SHRIKE_HOME/shrike.yaml`; a scanned project cannot set them:

```yaml
test_accounts:
  - {name: Ann, username: ann, password: "${ANN_PASSWORD}"}
  - {name: Ben, username: ben, password: "${BEN_PASSWORD}"}
```

Use two ordinary accounts. If they have different roles, set `role`, so that Shrike treats what B can read as a question and
not as a defect. The optional keys of `test_account`, such as `login_path`, work here too.
