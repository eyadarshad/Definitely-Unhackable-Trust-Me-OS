# Legal, Licensing & Commercial Boundaries Checklist

*Prepared for legal counsel review prior to signing commercial GA contracts.*

## 1. Open-Source Licence & Trademark Compliance
- **HSP Overlay Code & Automation:** Licensed under **Apache-2.0** (or agreed commercial/open-core terms); preserve upstream copyright notices and GPL obligations.
- **RPM Source Distribution:** For any GPL/LGPL binaries packaged in `build/rpm/` (`hsp-baseline` SRPM), publish corresponding source RPMs alongside binary RPMs.
- **Rocky Linux Trademark Policy:** HSP is an independent platform built *on* Rocky Linux 9; do not imply official Rocky Enterprise Software Foundation endorsement or ownership of upstream Rocky packages.

## 2. Commercial Contract & Liability Guardrails
- **No Absolute Security Warranty:** Contracts and marketing must never claim "unhackable", "impenetrable", "100% secure", or unverified CIS/ISO/FIPS certification.
- **Limitation of Liability:** Cap vendor liability strictly in proportion to annual fees paid, excluding customer application flaws, customer-disabled controls (`setenforce 0`), or unescrowed customer encryption keys.
- **Customer Ownership & Zero Lock-In:** Customer explicitly owns all data, logs, backups, encryption keys, and configuration files.
- **Data Processing (DPA):** For optional Managed Operations, define log retention, privacy redaction, access approval, and incident notification timelines.
- **Public-Sector Procurement:** Verify tender/quotation and vendor registration rules before bidding on public university contracts.
