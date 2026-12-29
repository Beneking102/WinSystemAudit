# Website of WinSystemAudit

The page at [winsystemaudit.benedikt-pkr.info](https://winsystemaudit.benedikt-pkr.info): what the script does, a real report and the questions it asks.

```sh
npm ci
npm run dev
npm test
npm run build
```

`npm run build` writes finished HTML to `dist/`. The page loads nothing from other hosts and sets no cookies.

`src/data/report.json` is a report from the CI. `node scripts/report.ts <Report.json> <Changes.log>` creates it from the files in the artifact `report-powershell`, folder `report-changes`.
