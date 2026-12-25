# shrike-supply

Lists what a project is built from, and under which licences.

| Step | Result |
| --- | --- |
| `supply.sbom` | A bill of materials in CycloneDX JSON, saved with the scan |
| `supply.licenses` | The licence of every dependency, with findings where your policy asks for them |

Both read lockfiles with Trivy. They run nothing from the project, and Trivy is told not to use the network.

```bash
shrike scan PATH --type licenses        # both steps
shrike sbom --output bom.cdx.json       # export from the latest scan
shrike sbom 3f9a --output bom.cdx.json  # from another scan, by the start of its id
```

Without `--output` the document is printed. An existing file is only replaced with `--force`.

## What is missing from the list

The coverage gaps of each step name what it could not include:

- dependency files in which Trivy found no packages, such as formats it does not support;
- dependencies declared without a lockfile, and requirements without an exact version;
- the indirect dependencies of `requirements.txt` and `pom.xml`;
- software inside container images.

Code that someone copied into the project by hand is never found. So the document itself calls the list `incomplete` if there are gaps, and `unknown` otherwise, never complete.

## Licences

**Shrike gives information, not legal advice.** It shows the licence each package declares and does not compare it with the package's files.

| Class | Examples | Default |
| --- | --- | --- |
| `permissive` | MIT, BSD, Apache-2.0 | Listed |
| `weak_copyleft` | LGPL, MPL-2.0, EPL-2.0 | Listed |
| `strong_copyleft` | GPL | Medium finding |
| `network_copyleft` | AGPL, SSPL-1.0, EUPL-1.2 | Medium finding |
| `restricted_use` | CC-BY-NC, BUSL-1.1, Elastic-2.0, PolyForm | Medium finding |
| `unknown` | Nothing declared, `UNLICENSED`, names Shrike does not know | Coverage gap |

The default suits a proprietary product that is given to customers. For `A OR B` the easier licence counts, for `A AND B` the stricter one. If a package lists several licences without saying how they combine, all of them count. Packages used only for development are listed but not reported. Trivy knows this only for some lockfiles, so elsewhere a package counts as part of the product.

Many lockfiles hold no licences. Install the packages inside the project folder first (`node_modules`, or a virtual environment for Python), and Shrike reads them there. If no licence at all is known, the step ends as unsupported, not as passed.

### Your own policy

Write `licenses.yaml` in Shrike's home directory (`$SHRIKE_HOME`, by default `~/.shrike`). A file of that name in the scanned project is ignored. If your file has a mistake, the step is blocked instead of using the default.

```yaml
findings:                    # severity per class, or none. Classes left out keep their default
  network_copyleft: high
  weak_copyleft: low
dev_dependencies: false      # true: also report packages used only for development
classes:                     # your own class for a licence name
  Acme Shared License: permissive
accepted:                    # packages you have reviewed, as ecosystem/name, with the reason
  npm/some-package: Commercial licence bought in May
```

`shrike scan` ends with exit code 2 for findings of high severity or above, so the default does not fail a build. Set a class to `high`, or use `--fail-on medium`, if it should.
