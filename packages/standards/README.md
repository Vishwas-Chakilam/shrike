# shrike-standards

Answers one question about a scan: which parts of well-known testing standards did it cover, and which not?

The step `standards.coverage` runs at the end of every scan, after all other checks. It looks only at recorded results and adds tables to the report, under "Additional results". Scans limited with `--only` leave it out. For a past scan, use the command:

```bash
shrike standards              # the latest scan
shrike standards 3f9a --json  # another scan, by the start of its id
```

The command works out the answer again from the stored results, so it also works for scans made before this package was installed.

## Results

| Result | Meaning |
| --- | --- |
| Issues found | At least one finding, or a failed test, belongs to the item. False positives and findings for information do not count |
| Checked, no issues found | Every step for the item ran, left no gaps and found nothing. Possible for only three items: known flaws in dependencies, leaked credentials, and infrastructure files |
| Partly checked | At least one step looked at part of the item and found nothing. The table says what is missing |
| Not checked | No step produced a result about the item. The table gives the reason |
| Needs a person | Nothing was found, and tools cannot judge the item |

Steps that were skipped, blocked, unsupported or in error count as not checked. So do steps that ran but had nothing to look at, such as an access check in a project where no route needs a login. If no step that looks at the project ran, `standards.coverage` is skipped as well.

The tables are Shrike's own estimate. They are not an audit and do not show that a project meets any standard.

## The mapping

`shrike_standards/mapping.yaml` holds the lists, the steps that look at part of each item, and the text about what is missing. Its first lines explain the fields. A test fails when the file names a step that does not exist, or when a Shrike rule reports a weakness that belongs to no item.

Findings are placed by their OWASP label, including its year, by their CWE number and, for a few checks that give neither, by rule name. The numbers per item follow the lists that OWASP publishes with each Top 10 category, with these differences:

- CWE-693 and CWE-1021 (missing security headers, framing) are placed under security configuration, where Shrike's own labels put them. OWASP lists them under design.
- CWE-20 is not counted as injection. It appears under input validation.
- Several entries of the CWE Top 25 include more specific weaknesses. CWE-94 includes CWE-95, for example.
- Flaws in dependencies count only under supply chain, components and dependencies, whatever their CWE number is.

## Sources

Identifiers and editions were checked on 24 December 2026. The mapping uses only identifiers and Shrike's own short titles and texts, and copies no text from the standards.

| List | Edition | Source | Licence of the source |
| --- | --- | --- | --- |
| OWASP Top 10 | 2025 and 2021 | [2025](https://top10.owasp.org/2025), [2021](https://top10.owasp.org/2021) | CC BY 3.0 |
| OWASP API Security Top 10 | 2023 | [api-security.owasp.org](https://api-security.owasp.org/editions/2023/en/0x11-t10) | CC BY-SA 4.0 |
| OWASP Top 10 for LLM Applications | 2025 | [genai.owasp.org](https://genai.owasp.org/llm-top-10/) | CC BY-SA 4.0 |
| OWASP Web Security Testing Guide | 4.2 | [wstg.owasp.org](https://wstg.owasp.org/v4.2/4-Web_Application_Security_Testing/) | CC BY-SA 4.0 |
| OWASP Application Security Verification Standard | 5.0.0 | [github.com/OWASP/ASVS](https://github.com/OWASP/ASVS/tree/v5.0.0/5.0/en) | CC BY-SA 4.0 |
| CWE Top 25 | 2026 | [cwe.mitre.org](https://cwe.mitre.org/top25/archive/2026/2026_cwe_top25.html) | [CWE terms of use](https://cwe.mitre.org/about/termsofuse.html) |

OWASP is a trademark of the OWASP Foundation. CWE is a trademark of The MITRE Corporation, copyright © 2006–2026. Neither organisation has reviewed or endorsed Shrike.

OWASP published a [2026 edition](https://genai.owasp.org/top-10-for-llm-applications-2026/) of the LLM list in August 2026, with different numbers. Shrike's rules still use the 2025 numbers, so the mapping does too.
