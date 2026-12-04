# Elizabeth Kindt — UX Portfolio

Personal portfolio site showcasing UX design and research work.

🔗 Live site: TBD

Built with plain HTML, CSS, and JavaScript - no frameworks.# portfolio


## Password-protected case studies

The four case study pages (`onetrav.html`, `ai-assistant.html`, `salesforce.html`, `work-item-distribution.html`) are encrypted and open behind a password page. The password is not stored in this repo.

To edit a case study, unlock the pages, make the edit, lock them again, and only then commit:

```
PORTFOLIO_PASSWORD='...' node tools/case-study-lock.mjs unlock
PORTFOLIO_PASSWORD='...' node tools/case-study-lock.mjs lock
```
