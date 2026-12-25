# shrike-static

Static analysis: code, secrets, dependencies, infrastructure and AI code.

It also holds `image.scan` (`--type container`), which runs after the application has started: known flaws in the system
packages and libraries inside the application's container images. Docker copies each image to a file in the run folder,
Trivy reads that file, and the file is deleted. There is one finding per package.
System packages without an update share one finding of low severity, which states the ratings of their advisories. Flaws that the dependency checks have
already reported are not repeated, and images that Shrike chose itself are listed as not examined.
