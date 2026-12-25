# detections

YARA and Sigma detection rules by Turki Almalki. Most of them come from the write-ups on [turkisecurity.com](https://turkisecurity.com).

## Layout

| Directory | Contents |
|-----------|----------|
| `yara/` | YARA rules for file/memory scanning |
| `sigma/` | [Sigma](https://sigmahq.io/) rules for SIEM detection |

## CI

Every push runs two checks:

- **YARA:** each `.yar` file is compiled with `yara --fail-on-warnings`. Any error or warning fails the build.
- **Sigma:** each rule is checked with `sigma check` from [sigma-cli](https://github.com/SigmaHQ/sigma-cli).

## Conventions

- One rule (or tight rule family) per file, named after the rule.
- YARA rule names: `SUSP_`/`MAL_`/`HUNT_` prefix, PascalCase.
- Sigma filenames follow SigmaHQ style: `<category>_<product>_<description>.yml`.
- Every rule carries `author`, `date`, `description`, and a `reference` where one exists.

## License

[Detection Rule License (DRL) 1.1](LICENSE.md). Free to use with attribution.
