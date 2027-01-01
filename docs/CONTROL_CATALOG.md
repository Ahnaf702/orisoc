# Controls and obligations

<!-- Written by backend/tools/governance_docs.py. Do not edit. -->

The packs are proposals. Nothing of them is in force before two people of your organization approved it, and a clause that we could not read at its publisher needs a note of the person who read it. This is no legal advice.

## Controls

| Control | Purpose | Kind | How | Valid for | Target | Names it |
|---|---|---|---|---|---|---|
| **LOG-01** Every system that should send logs does (critical) | An investigation needs the logs of all systems | detective | automated | 1 days | 100 % | CIS Controls, Cybersecurity Framework, Digital Operational Resilience Act, GLBA Safeguards Rule, Guideline on ICT Security, HIPAA Security Rule, IEC 62443, ISO/IEC 27001, NIST Cybersecurity Framework, NIST SP 800-53 and 800-53A, NIST SP 800-92, PCI DSS, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **LOG-02** Records have the fields that detection needs (critical) | A rule cannot see a field that is not there | detective | automated | 1 days | 100 % | Guideline on ICT Security, NIST Cybersecurity Framework, NIST SP 800-53 and 800-53A, PCI DSS |
| **LOG-03** Clocks are right | Events of several systems need one order | detective | automated | 1 days | 100 % | CIS Controls, Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, NIST SP 800-53 and 800-53A, PCI DSS |
| **LOG-04** Losses and silence are found | A gap has to be known before it is needed | detective | automated | 1 days | 100 % | NIST SP 800-53 and 800-53A, NIST SP 800-92, PCI DSS, SOC 2 Trust Services Criteria |
| **LOG-05** Logs are kept long enough | Rules and investigations ask for old events | preventive | automated | 2 days | 100 % | CIS Controls, Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, Internal security and audit policy, NIST SP 800-53 and 800-53A, NIST SP 800-92, NYDFS Cybersecurity Regulation, PCI DSS |
| **LOG-06** Archives can be read again | A copy that nobody can read is no copy | detective | automated | 7 days | 100 % | Guideline on ICT Security |
| **LOG-07** Important alerts are looked at in time (critical) | An alert helps only when somebody reads it | detective | automated | 1 days | 95 % | CIS Controls, Cybersecurity Framework, Guideline on ICT Security, HIPAA Security Rule, ISO/IEC 27001, Internal security and audit policy, NIST SP 800-53 and 800-53A, PCI DSS, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **LOG-08** The audit log of OriSOC is whole (critical) | Who watches has to be watched | detective | automated | 1 days | 100 % | Cybersecurity Framework, General Data Protection Regulation, Guideline on ICT Security, HIPAA Security Rule, ISO/IEC 27001, NIST SP 800-53 and 800-53A, PCI DSS |
| **DET-01** Detection rules run with the logs that they need (critical) | A rule without logs finds nothing | detective | automated | 1 days | 95 % | Cybersecurity Framework, Digital Operational Resilience Act, GLBA Safeguards Rule, Guideline on ICT Security, IEC 62443, ISO/IEC 27001, NIST Cybersecurity Framework, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **DET-02** The coverage of techniques is known | A gap that is known can be closed | detective | automated | 7 days | 50 % | ISO/IEC 27001, MITRE ATT&CK |
| **DET-03** Noisy rules are tuned | People stop looking at noise | corrective | automated | 31 days | 90 % | Cybersecurity Framework |
| **DET-04** Information about threats is fresh | Old indicators find old attacks | detective | automated | 7 days | 1 % | Guideline on ICT Security, ISO/IEC 27001, NIST Cybersecurity Framework |
| **IAM-01** Privileged people use a second factor (critical) | A stolen password alone must not be enough | preventive | automated | 1 days | 100 % | Cybersecurity Framework, General Data Protection Regulation, Guideline on ICT Security, PCI DSS, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **IAM-02** Accounts that nobody uses are turned off | An account without an owner is a door | preventive | automated | 2 days | 100 % | CIS Controls, NIST SP 800-53 and 800-53A, PCI DSS, SOC 2 Trust Services Criteria |
| **IAM-03** Rights are reviewed | Rights grow when nobody looks | detective | automated | 7 days | 100 % | Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, NIST Cybersecurity Framework, NYDFS Cybersecurity Regulation, PCI DSS, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **IAM-04** The use of privileged rights is looked at | Strong rights need a second look | detective | automated | 7 days | 100 % | Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, SWIFT Customer Security Controls Framework |
| **IAM-05** Duties are separated | Nobody should be able to do and approve the same | preventive | automated | 7 days | 100 % | NIST Cybersecurity Framework, NIST SP 800-53 and 800-53A, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **IAM-06** Access follows the work of people | Who leaves has no more access | corrective | manual | 92 days | 100 % | Cybersecurity Framework, ISO/IEC 27001, NIST SP 800-53 and 800-53A, SOC 2 Trust Services Criteria |
| **IAM-07** Guessing passwords is stopped | Guessing must not work | preventive | automated | 7 days | 100 % | PCI DSS |
| **INC-01** Incidents are handled in time (critical) | Time decides how large the damage is | corrective | automated | 1 days | 90 % | Digital Operational Resilience Act, Guideline on ICT Security, ISO/IEC 27001, ISO/IEC 27035, NIST Cybersecurity Framework, NIST SP 800-53 and 800-53A, NIST SP 800-61, PCI DSS, SOC 2 Trust Services Criteria |
| **INC-02** Cases are closed with a reason | Others learn only from what is written | detective | automated | 7 days | 95 % | Guideline on ICT Security |
| **INC-04** Authorities are told in time (critical) | The law and the supervisor ask for it | corrective | automated | 1 days | 100 % | Cyber Security Act, Cybersecurity Framework, Digital Operational Resilience Act, General Data Protection Regulation, Guideline on ICT Security, MAS Technology Risk Management Guidelines and notices, NIS 2 Directive, NYDFS Cybersecurity Regulation, RBI directions on IT governance and cyber security |
| **INC-05** Lessons are learned | The same incident should not come twice | corrective | manual | 185 days | 100 % | Cybersecurity Framework, ISO/IEC 27035, SOC 2 Trust Services Criteria |
| **INC-06** The plan for incidents is exercised | A plan that nobody tried fails | corrective | manual | 365 days | 1 % | Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, ISO/IEC 27035, NIST SP 800-61, PCI DSS, SWIFT Customer Security Controls Framework |
| **INC-07** Somebody is on duty around the clock | Attackers work at night | detective | automated | 2 days | 100 % | Cybersecurity Framework, Guideline on ICT Security |
| **VUL-01** Serious vulnerabilities are repaired in time | Known holes are used first | corrective | automated | 7 days | 100 % | Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, NIST Cybersecurity Framework, NIST SP 800-53 and 800-53A, PCI DSS, SOC 2 Trust Services Criteria, SWIFT Customer Security Controls Framework |
| **VUL-02** Penetration is tested by somebody independent | Builders do not see their own holes | detective | manual | 365 days | 1 % | Cybersecurity Framework, Guideline on ICT Security, PCI DSS |
| **AST-01** Important systems are known and have an owner | Nobody protects what nobody knows | preventive | automated | 7 days | 95 % | Cybersecurity Framework, NIST Cybersecurity Framework |
| **CHG-01** Changes of detection are agreed by a second person | A rule that is off protects nobody | preventive | automated | 7 days | 90 % | Guideline on ICT Security, ISO/IEC 27001, NIST SP 800-53 and 800-53A, SOC 2 Trust Services Criteria |
| **CHG-02** Changed settings are noticed | Quiet changes weaken protection | detective | automated | 1 days | 100 % | Guideline on ICT Security, ISO/IEC 27001, NIST SP 800-53 and 800-53A, SOC 2 Trust Services Criteria |
| **CHG-03** Releases are tested and approved | An update must not break protection | preventive | manual | 185 days | 100 % | SOC 2 Trust Services Criteria |
| **CHG-04** Systems are hardened | The default is rarely safe | preventive | manual | 185 days | 100 % | CIS Benchmarks |
| **RES-01** Backups can be restored (critical) | Only a restore proves a backup | corrective | manual | 92 days | 1 % | Cybersecurity Framework, Digital Operational Resilience Act, Guideline on ICT Security, ISO/IEC 27001, NIST Cybersecurity Framework, NIST SP 800-53 and 800-53A, SOC 2 Trust Services Criteria |
| **RES-02** Recovery is exercised | Continuity needs practice | corrective | manual | 365 days | 1 % | Digital Operational Resilience Act, Guideline on ICT Security, ISO 22301, SOC 2 Trust Services Criteria, UK rules for operational resilience |
| **RES-03** Collection goes on when one server fails | Attacks do not wait for a repair | preventive | manual | 185 days | 1 % | Guideline on ICT Security |
| **OPS-01** The monitoring is monitored (critical) | Silence looks like peace | detective | automated | 1 days | 99 % | NIST SP 800-53 and 800-53A, PCI DSS, SOC 2 Trust Services Criteria |
| **OPS-03** There is enough disk for the coming month | A full disk loses events | preventive | automated | 2 days | 100 % | Guideline on ICT Security |
| **EVD-01** Evidence under a hold is intact (critical) | Evidence must survive the normal deletion | preventive | automated | 2 days | 100 % | Guideline on ICT Security, ISO/IEC 27001, ISO/IEC 27037 |
| **EVD-02** The chain of custody is whole (critical) | Evidence needs an unbroken story | detective | automated | 2 days | 100 % | Guideline on ICT Security, ISO/IEC 27001, ISO/IEC 27037, NIST Cybersecurity Framework |
| **PAY-01** No card numbers in the logs (critical) | Card data in logs widens the scope and the damage | preventive | automated | 2 days | 100 % | Guideline on ICT Security, PCI DSS |
| **PAY-02** Payment records are complete | A missing record can hide a fraud | detective | automated | 2 days | 100 % | no pack |
| **PAY-03** Nobody enters and approves the same payment (critical) | Two people are the oldest control of a bank | detective | automated | 2 days | 100 % | no pack |
| **PAY-04** The SWIFT environment is attested | The network asks for it every year | preventive | manual | 365 days | 1 % | Guideline on ICT Security, SWIFT Customer Security Controls Framework |
| **PAY-05** Suspicious payments reach the right people | Only authorized people may judge them | corrective | automated | 7 days | 100 % | Instructions of the Bangladesh Financial Intelligence Unit on money laundering and the financing of terrorism |
| **PRV-01** Old events are deleted | Data is kept no longer than needed | preventive | automated | 7 days | 100 % | General Data Protection Regulation, ISO/IEC 27001, SOC 2 Trust Services Criteria |
| **PRV-02** Large exports have a second person | Data leaves in one click | preventive | automated | 7 days | 100 % | General Data Protection Regulation, ISO/IEC 27001 |
| **PRV-03** The processing of personal data is written down | People have a right to know | preventive | manual | 365 days | 1 % | General Data Protection Regulation |
| **SUP-01** Suppliers are reviewed | Their weakness is yours | preventive | automated | 7 days | 100 % | Cybersecurity Framework, Digital Operational Resilience Act, Guideline on ICT Security, ISO/IEC 27001, NIST Cybersecurity Framework, PCI DSS, SOC 2 Trust Services Criteria |
| **AUT-01** Live response has two people (critical) | A wrong action can stop the bank | preventive | automated | 7 days | 100 % | OWASP guidance for language models and agents, SOC 2 Trust Services Criteria |
| **AI-01** Every hosted model is approved (critical) | Data leaves only to whom somebody agreed | preventive | automated | 2 days | 100 % | Guideline on ICT Security, ISO/IEC 42001, NIST AI Risk Management Framework |
| **AI-02** Models get only what they may see (critical) | The least data is the safest | preventive | automated | 7 days | 100 % | Guideline on ICT Security, NIST AI Risk Management Framework, OWASP guidance for language models and agents |
| **AI-03** People decide about drafts of models | A model has no responsibility | detective | automated | 7 days | 50 % | Artificial Intelligence Act, ISO/IEC 42001, NIST AI Risk Management Framework, OWASP guidance for language models and agents |
| **AI-04** The assistant is tested | Mistakes have to be found before people rely on it | detective | manual | 92 days | 1 % | NIST AI Risk Management Framework, OWASP guidance for language models and agents |
| **DEV-01** Releases are signed and have a list of parts | You know what you run | preventive | manual | 185 days | 100 % | NIST SP 800-218 (SSDF), SLSA, SPDX or CycloneDX |
| **DEV-02** Vulnerabilities in releases are handled | Every program has some | corrective | manual | 92 days | 1 % | ISO/IEC 29147, NIST SP 800-218 (SSDF) |
| **KEY-01** Keys are changed regularly | An old key was seen by many | preventive | automated | 7 days | 100 % | Guideline on ICT Security |
| **KEY-02** Validated modules are used where a contract asks for them | The contract says so | preventive | manual | 365 days | 100 % | Common Criteria, FIPS 140-3 |
| **GOV-01** Risks are assessed | Controls follow risks | preventive | manual | 365 days | 1 % | Guideline on ICT Security |
| **GOV-02** Controls are audited | Somebody independent has to look | detective | automated | 7 days | 1 % | Cybersecurity Framework, Guideline on ICT Security, ISO/IEC 27001, NIST SP 800-53 and 800-53A, SOC 2 Trust Services Criteria |
| **GOV-03** The management looks at security | Who pays has to know | detective | manual | 185 days | 1 % | ISO/IEC 27001, NIST Cybersecurity Framework |
| **GOV-04** People are trained | Most attacks begin with a person | preventive | manual | 365 days | 95 % | Artificial Intelligence Act, Guideline on ICT Security, SWIFT Customer Security Controls Framework |
| **GOV-05** Policies are approved and in date | People need a rule that is valid | preventive | automated | 7 days | 100 % | HIPAA Security Rule |

## Obligations

65 instruments in 11 packs with 204 clauses. 2 were checked at their publisher, 11 only in another source, and 52 could not be checked. An instrument without clauses stands here so that somebody can decide about it. Its text is not in OriSOC.

### AI governance

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [ISO/IEC 42001](https://www.iso.org/standard/81230.html) 2023 | ISO and IEC | assurance | 2 |  | **not checked** |  |
| [ISO/IEC 23894](https://www.iso.org/standard/77304.html) 2023 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework) 1.0, with the Generative AI Profile of 2024 | NIST | guidance | 3 |  | **not checked** |  |
| [OWASP guidance for language models and agents](https://genai.owasp.org/) Present edition to be confirmed | OWASP | guidance | 3 |  | **not checked** |  |
| [MITRE ATLAS](https://atlas.mitre.org/) Present edition | MITRE | guidance | 0 |  | **not checked** |  |
| [Artificial Intelligence Act](https://eur-lex.europa.eu/eli/reg/2024/1689/oj) Regulation (EU) 2024/1689, amended by (EU) 2026/1744 | European Union | law | 2 | 2024-08-01 | in another source, 2027-01-01 | Duties for high-risk systems of Annex III begin on 2 December 2027, and for those in products on 2 August 2028. Duties to tell people about AI are separate. |

### Assurance and security management

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [SOC 2 Trust Services Criteria](https://www.aicpa-cima.com/) 2017 criteria, 2022 points of focus | AICPA | assurance | 13 |  | **not checked** | More criteria with owners and tests are under Assurance. This list joins them with the shared controls. |
| [ISO/IEC 27001](https://www.iso.org/standard/27001) 2022 | ISO and IEC | assurance | 17 | 2022-10-01 | in another source, 2027-01-01 |  |
| [ISO/IEC 27002](https://www.iso.org/standard/75652.html) 2022 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO/IEC 27004](https://www.iso.org/standard/64120.html) 2016 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO/IEC 27005](https://www.iso.org/standard/80585.html) 2022 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO 31000](https://www.iso.org/standard/65694.html) 2018 | ISO | guidance | 0 |  | **not checked** |  |
| [COBIT](https://www.isaca.org/resources/cobit) 2019 | ISACA | guidance | 0 |  | **not checked** |  |
| [Internal security and audit policy]() Yours | Your organization | policy | 2 |  | **not checked** | Enter the clauses of your own policies. They are often stricter than the law. |

### Bangladesh banking

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [Guideline on ICT Security](https://www.bb.org.bd/aboutus/regulationguideline/brpd/jun192023_ictsecurityv4.pdf) Version 4.0, 2023 | Bangladesh Bank | regulation | 33 | 2023-04-01 | at the publisher, 2027-01-01 | The document says 2023. Other pages say April 2023, and the address of the file names 19 June 2023. |
| [Cybersecurity Framework](https://www.bb.org.bd/aboutus/regulationguideline/brpd/Cybersecurity%20Framework.pdf) Version 1.0, 2026 | Bangladesh Bank | regulation | 27 | 2026-03-29 | at the publisher, 2027-01-01 | BRPD-2 Circular No. 02 of 29 March 2026, as other pages report. The framework itself names only the year. News of December 2026 says that Bangladesh Bank plans to publish the circular again with penalties. Look for a newer one before you approve this. |
| [Guidelines on Cloud Computing](https://www.bb.org.bd/en/index.php/about/guidelist) 2023 | Bangladesh Bank | regulation | 0 | 2023-03-01 | in another source, 2027-01-01 | The publication itself was not read. Clauses have to be entered from it. |
| [Guidelines on outsourcing of banks](https://www.bb.org.bd/en/index.php/about/guidelist) Present edition to be confirmed | Bangladesh Bank | regulation | 0 |  | **not checked** | The edition that is in force has to be confirmed. |

### Bangladesh law and financial intelligence

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [Cyber Security Act](http://bdlaws.minlaw.gov.bd/) Act No. 81 of 2026 | Parliament of Bangladesh | law | 1 | 2025-05-21 | in another source, 2027-01-01 | Other pages report the number, the date and amendments in June and late 2026. The text in Bengali has to be read by your lawyers. |
| [Personal Data Protection Act](http://bdlaws.minlaw.gov.bd/) Act No. 63 of 2026 | Parliament of Bangladesh | law | 2 | 2025-11-06 | in another source, 2027-01-01 | Section 23 and sections 31 to 35 begin on a date that the government names, after 18 months. |
| [National Data Management Act](http://bdlaws.minlaw.gov.bd/) 2026 | Parliament of Bangladesh | law | 0 | 2026-04-10 | in another source, 2027-01-01 |  |
| [Instructions of the Bangladesh Financial Intelligence Unit on money laundering and the financing of terrorism](https://www.bb.org.bd/bfiu/) Present circular to be confirmed | Bangladesh Financial Intelligence Unit | regulation | 1 |  | **not checked** | Only authorized compliance people decide about a report of a suspicious transaction. OriSOC keeps the evidence of a referral and sends nothing. |

### Card payments and financial messaging

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [PCI DSS](https://www.pcisecuritystandards.org/document_library/) 4.0.1 | PCI Security Standards Council | contract | 17 | 2024-06-01 | in another source, 2027-01-01 | The council asked for comments in June and July 2026. There is no date for the next version. |
| [PCI PIN Security](https://www.pcisecuritystandards.org/document_library/) Present edition to be confirmed | PCI Security Standards Council | contract | 0 |  | **not checked** |  |
| [SWIFT Customer Security Controls Framework](https://www.swift.com/myswift/customer-security-programme-csp) v2026 | Swift | contract | 0 | 2025-07-01 | in another source, 2027-01-01 | Attestations until 31 December 2026 use this edition. |
| [SWIFT Customer Security Controls Framework](https://www.swift.com/myswift/customer-security-programme-csp) v2027 | Swift | contract | 10 | 2026-07-10 | in another source, 2027-01-01 | For attestations from July to December 2027. Vaults for secrets and keys come into scope. |

### Incident handling and resilience

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [ISO/IEC 27035](https://www.iso.org/standard/78973.html) Parts 1 and 2, 2023 | ISO and IEC | guidance | 1 |  | **not checked** |  |
| [ISO/IEC 27037](https://www.iso.org/standard/44381.html) 2012 | ISO and IEC | guidance | 1 |  | **not checked** |  |
| [ISO/IEC 27041](https://www.iso.org/standard/44405.html) 2015 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO/IEC 27042](https://www.iso.org/standard/44406.html) 2015 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO/IEC 27043](https://www.iso.org/standard/44407.html) 2015 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO 22301](https://www.iso.org/standard/75106.html) 2019 | ISO | assurance | 1 |  | **not checked** |  |
| [NIST SP 800-61](https://csrc.nist.gov/pubs/sp/800/61/r3/final) Revision 3, 2025 | NIST | guidance | 1 |  | **not checked** |  |
| [NIST SP 800-92](https://csrc.nist.gov/pubs/sp/800/92/final) 2006, a revision is in draft | NIST | guidance | 1 |  | **not checked** |  |

### International banking

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [Digital Operational Resilience Act](https://eur-lex.europa.eu/eli/reg/2022/2554/oj) Regulation (EU) 2022/2554 | European Union | law | 6 | 2025-01-17 | **not checked** |  |
| [NIS 2 Directive](https://eur-lex.europa.eu/eli/dir/2022/2555/oj) Directive (EU) 2022/2555 | European Union | law | 1 | 2024-10-18 | **not checked** | National law decides. Banks follow DORA first. |
| [UK rules for operational resilience](https://www.bankofengland.co.uk/prudential-regulation/publication/2021/march/operational-resilience-ss) SS1/21 and PS21/3 | PRA and FCA | regulation | 1 |  | **not checked** |  |
| [GLBA Safeguards Rule](https://www.ecfr.gov/current/title-16/chapter-I/subchapter-C/part-314) 16 CFR Part 314 | United States Federal Trade Commission | law | 1 |  | **not checked** |  |
| [FFIEC IT Examination Handbook](https://ithandbook.ffiec.gov/) Several booklets | FFIEC | guidance | 0 |  | **not checked** |  |
| [NYDFS Cybersecurity Regulation](https://www.dfs.ny.gov/industry_guidance/cybersecurity) 23 NYCRR Part 500, as amended in 2023 | New York State Department of Financial Services | regulation | 3 |  | **not checked** |  |
| [MAS Technology Risk Management Guidelines and notices](https://www.mas.gov.sg/regulation/guidelines/technology-risk-management-guidelines) 2021 and later notices | Monetary Authority of Singapore | regulation | 1 |  | **not checked** |  |
| [RBI directions on IT governance and cyber security](https://www.rbi.org.in/) 2023 and later | Reserve Bank of India | regulation | 1 |  | **not checked** |  |

### Privacy and cloud

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [ISO/IEC 27701](https://www.iso.org/standard/85819.html) 2025 | ISO and IEC | assurance | 0 | 2025-10-14 | in another source, 2027-01-01 | The new edition stands on its own. |
| [ISO/IEC 27018](https://www.iso.org/standard/27018) 2025 | ISO and IEC | guidance | 0 |  | in another source, 2027-01-01 |  |
| [ISO/IEC 27017](https://www.iso.org/standard/43757.html) Present edition to be confirmed | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [Cloud Controls Matrix](https://cloudsecurityalliance.org/research/cloud-controls-matrix) Present edition to be confirmed | Cloud Security Alliance | standard | 0 |  | **not checked** |  |
| [General Data Protection Regulation](https://eur-lex.europa.eu/eli/reg/2016/679/oj) Regulation (EU) 2016/679 | European Union | law | 5 | 2018-05-25 | **not checked** | The Digital Omnibus of the EU may change parts of it. Check the present text. |
| [UK GDPR and Data Protection Act 2018](https://www.legislation.gov.uk/ukpga/2018/12/contents) As amended | United Kingdom | law | 0 |  | **not checked** |  |

### Procurement and special sectors

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [FIPS 140-3](https://csrc.nist.gov/projects/cryptographic-module-validation-program) 140-3 | NIST | contract | 1 |  | **not checked** | OriSOC itself has no validated module. Name the modules of your systems, with their certificates. |
| [Common Criteria](https://www.commoncriteriaportal.org/) CC:2022 | Common Criteria Recognition Arrangement | contract | 1 |  | **not checked** | OriSOC is not certified. |
| [IEC 62443](https://www.iec.ch/blog/understanding-iec-62443) Several parts | IEC | standard | 1 |  | **not checked** |  |
| [HIPAA Security Rule](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C) 45 CFR Part 164, Subpart C | United States Department of Health and Human Services | law | 3 |  | **not checked** |  |

### Product security

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [NIST SP 800-218 (SSDF)](https://csrc.nist.gov/pubs/sp/800/218/final) 1.1 | NIST | guidance | 3 |  | **not checked** |  |
| [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/) Present edition to be confirmed | OWASP | standard | 0 |  | **not checked** |  |
| [OWASP API Security Top 10](https://owasp.org/API-Security/) 2023 | OWASP | guidance | 0 |  | **not checked** |  |
| [ISO/IEC 27034](https://www.iso.org/standard/44378.html) Several parts | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [ISO/IEC 29147](https://www.iso.org/standard/72311.html) 2018 | ISO and IEC | guidance | 1 |  | **not checked** |  |
| [ISO/IEC 30111](https://www.iso.org/standard/69725.html) 2019 | ISO and IEC | guidance | 0 |  | **not checked** |  |
| [SLSA](https://slsa.dev/) Present edition to be confirmed | Open Source Security Foundation | guidance | 1 |  | **not checked** |  |
| [SPDX or CycloneDX](https://cyclonedx.org/) Present edition | Linux Foundation and OWASP | standard | 1 |  | **not checked** |  |

### Security operations

| Instrument | Issuer | Kind | Clauses | In force | Checked | Note |
|---|---|---|---|---|---|---|
| [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework) 2.0 | NIST | standard | 14 | 2024-02-26 | **not checked** |  |
| [NIST SP 800-53 and 800-53A](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) Revision 5 | NIST | standard | 14 |  | **not checked** |  |
| [CIS Controls](https://www.cisecurity.org/controls) 8.1 | Center for Internet Security | standard | 5 |  | **not checked** |  |
| [CIS Benchmarks](https://www.cisecurity.org/cis-benchmarks) One for each product | Center for Internet Security | guidance | 1 |  | **not checked** |  |
| [MITRE ATT&CK](https://attack.mitre.org/) The one that the rules name | MITRE | guidance | 1 |  | **not checked** |  |
