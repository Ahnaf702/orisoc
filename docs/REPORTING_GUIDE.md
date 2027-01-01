# Reporting guide

A report in OriSOC is made once from a **snapshot**. Every file, page, link and later check comes from that snapshot, so the PDF and the spreadsheet can never disagree, and a report of March still says in
December what it said in March.

- [Make a report](#make-a-report)
- [From draft to final](#from-draft-to-final)
- [Send it](#send-it)
- [Schedules](#schedules)
- [Design your own](#design-your-own)
- [What the figures mean](#what-the-figures-mean)
- [Sentences by a language model](#sentences-by-a-language-model)
- [Who may do what](#who-may-do-what)
- [Check a report without OriSOC](#check-a-report-without-orisoc)
- [Limits](#limits)

![Catalog of reports](images/reporting.png)

## Make a report

1. **Reporting → Catalog**. There are 168 outputs for 20 kinds of readers, and each group is also one report, marked "whole pack". Every output has an English and a Bengali title.
2. Choose **Make**, then the time: the last days, or two moments in UTC. A report about one incident asks for the case.
3. **Look at it first** shows the present figures and keeps nothing. **Make the report** keeps the snapshot.

[Examples](examples/README.md) of finished reports with invented data are in the repository. [All outputs](AUDIT_AND_REPORT_COVERAGE.md#reports) with their sources and gaps are in one table.

Ten outputs are only filled in part, because their facts are not in OriSOC: a budget, contracts, trainings. Such a report says so at that place. Add the rest under **Remarks**.

## From draft to final

| State | What it means |
|---|---|
| Draft | Somebody made it. Nobody looked at it. |
| Reviewed | Another person read it |
| Final | Another person approved it. Nothing changes any more. |
| Corrected by a newer one | It was wrong. The newer one says why, and this one stays readable. |

Whoever made a report cannot review or approve it. **Correct it** makes a new revision with a reason. It keeps the old figures unless you choose to count again with the data of now.

## Send it

**Links** gives one person one file for some hours. The reader signs in with the own account: a link that was forwarded opens nothing. It ends by time, after a number of uses, or at once with **Take back**.

Every download asks again what the reader may see. When somebody lost a right after the report was sent, the link stops working. A final report can be **released** to somebody who lacks the rights for its data, such as a
member of the board. That takes the right to approve, a reason, and is written down. Each page names who downloaded it, unless an administrator turned that off. **Who opened it** lists all of it.

**Reporting → Settings** says who may get reports at all: single addresses, or `@bank.example` for a domain.

OriSOC never sends a report to an authority. See [duties to authorities](COMPLIANCE_GUIDE.md#duties-to-authorities).

## Schedules

**Reporting → Schedules → New schedule**. Reports come at each shift, daily, weekly, monthly, quarterly, yearly, for each new case, or when a metric reaches a value.

- Hours are those of the calendar under **Settings**: time zone, working days, holidays and the beginning of shifts. A day begins at its own midnight, also when the clock changes.
- A report waits some minutes for events that come late. Fifteen is the default.
- Each period is made once. What was missed while OriSOC stood still is made afterwards.
- It is made **with the rights of its owner**, looked at each time. When the owner leaves, the schedule stops and says so.
- With **needs approval**, recipients hear of it only after somebody approved it. That is the default.

Recipients get a [message](ADMIN_GUIDE.md#messages) with the link, never the file.

## Design your own

![Designer](images/report-designer.png)

**Design from it** next to a report copies it. **Own designs → New design** begins with an empty one. A design has parts in an order: text, figures, a table, a chart with its table, or a new page. Choose among the
lists and metrics that exist. Nobody writes a query here, and a list needs the same right as its page in the console. Versions are kept, and **Go back to it** returns to one.

Your name, color and last line stand on each page.

## What the figures mean

The [metric dictionary](METRIC_DICTIONARY.md) says for each metric what is counted, what is left out, which clock counts, and who answers for it. The same list is under **Reporting → Metrics**. A board and a report with the same metric count it in
the same place of the code.

| Rule | Example |
|---|---|
| **Missing is not zero.** | No source reported: "not known", and why. Never "0 incidents". |
| Times name their step. | "Time until contained" and "time until closed" are two metrics. None is called MTTR. |
| Open work is apart from finished work. | The mean counts closed cases. Beside it stands how many are still open. |
| False alarms are a share of what somebody judged. | "3 % of 40 judged, 212 not judged" |
| Mean, median and 95 of 100 stand together. | A few long cases do not hide |

Each report says at its beginning how many of the expected sources sent readable records in the period, and which problems they had.

## Sentences by a language model

By default the short text at the top is written by fixed rules. With an [approved model](AI_INTEGRATION_GUIDE.md#approve-a-hosted-model) you can choose **By a language model**. Then:

- All numbers are still counted by OriSOC.
- Each sentence has to name a part that exists, and each number in it has to stand in that part. A sentence that fails is left out, and the reviewer sees it.
- It stays a draft until a person has read it.
- When the model does not answer, the same report has the sentences of the fixed rules.

A model decides nothing: no approval, no state of a control, no message.

## Who may do what

| To | Right |
|---|---|
| Read reports | `reports:read` |
| Make one, and download it | `exports:read` |
| Design | `reports:author` |
| Schedule, set the calendar, delete drafts | `reports:write` |
| Review and approve | `reports:approve` |
| Send links | `reports:share` |
| Say who may get reports | `users:manage` |

Beyond that, each part needs the right for its own data. A part without it is left out, and the report says so. Cases of a closed group appear in no report of others, also not as a count.

## Check a report without OriSOC

**All with proof (zip)** holds the snapshot, all formats, the versions that were used, and a signature:

```sh
python3 scripts/verify_evidence.py docs/examples/soc-daily.zip --key docs/examples/public-key.txt
```

```text
OK     7 files are as they were signed on … by tenant default with key …
```

For your own reports, take the key from **Evidence → Archives and keys** and not from the package. The [guide for auditors](AUDITOR_GUIDE.md) explains what the check proves.

## Limits

- The words of OriSOC are translated into Bengali: titles, headings, columns and states. Names, log lines and texts that people wrote stay as they are. No native speaker has reviewed the translation yet.
- PDF files are not tagged for screen readers. HTML files are made for them.
- A table has at most 5,000 rows, and says when there are more.
- How long a report takes is in the [benchmark](BENCHMARK.md#reports-while-events-arrive).
