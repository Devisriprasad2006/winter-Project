# Secure Code Analyzer

A frontend-only cybersecurity dashboard built with React, TypeScript, and Vite. It demonstrates scan workflows, vulnerability review, analytics, local preferences, and printable reports without a backend or external API.

## Run locally

```sh
npm install
npm run dev
```

## Demo workflows

- **Overview:** review sample scan totals, severity counts, scores, charts, and recent activity.
- **New Scan:** add supported source files (up to 10 MB each) or edit a sample snippet, then run a simulated scan.
- **Results and Vulnerabilities:** filter findings, inspect code examples, update remediation status, and copy snippets.
- **History:** search, filter, sort, paginate, open, and delete browser-stored demo scans.
- **Analytics:** change the date window to explore scan and finding trends.
- **Reports:** preview a scan report, download a PDF, or print/save the preview as PDF.
- **Settings:** manage the demo profile, theme, language, and notification preferences.
- **Help:** read workflow guides and frequently asked questions.

Scans and findings are **simulated examples**, not actual security analysis. Uploaded files are processed only in the browser and are not sent to a server. Demo scans and preferences are stored in browser `localStorage`; clearing site data removes them.

## Checks

```sh
npm run lint
npx tsc --noEmit
npm run build
```
