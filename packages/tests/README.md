# shrike-tests

Tests of behaviour. Each step can be run alone with `--only`.

| Step | What it does |
| --- | --- |
| `func.existing` | Runs the project's own test suites in a container |
| `func.generated` | Writes tests from the requirements and the API description, checks them, and runs each twice |
| `func.journeys` | Signs in and out, and follows a record from creation to deletion through the API |
| `cli.behaviour` | Runs the project's commands with normal, wrong and missing input |
| `desktop.smoke` | Opens Python desktop programs on a virtual screen, and reads the security settings of Electron programs |
| `perf.load` | Load, stepped load and endurance, in deep scans or with `--type performance` |

Everything runs in Shrike's containers, without internet access. A test that could not run is reported as blocked, never as
passed.

Run the tests of this package with `pytest packages/tests`.
