# Driver indicators

`driver-indicators.json` contains 542 whole-image Authenticode SHA-256 deny
indicators from Microsoft's [recommended driver block rules](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/design/microsoft-recommended-driver-block-rules).

| Source field | Value |
| --- | --- |
| Publisher | Microsoft Corporation |
| Download | [VulnerableDriverBlockList.zip](https://aka.ms/VulnerableDriverBlockList) |
| Policy file | `VulnerableDriverBlockList/DriverPolicy_Enforced.xml` |
| Policy version | `10.0.29545.0` |
| Retrieved (UTC) | `2026-12-08` |
| Archive SHA-256 | `381e9c886c6f1b1eafe23597d5d92a538e69ac26f031f96ae07433acdae82b43` |
| Indicator algorithm | `sha256_authenticode` |

The catalog selects `Deny` rules with 64 hexadecimal hash characters and
whole-image SHA-256 identifiers. Each entry retains its source rule's friendly
name. Matching uses the Windows Authenticode image digest calculated with
`CryptCATAdminCalcHashFromFileHandle2` and SHA-256.

The service compares these indicators with locally registered driver files and
driver-load events from an existing Sysmon installation. Driver-registration
findings and observed driver loads retain their distinct origins.

Implementation: [driver matching](../src/runtime/defense/drivers.rs),
[Authenticode digest](../../r13-winsec/src/file/trust.rs).
