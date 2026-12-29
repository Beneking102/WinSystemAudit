import { CopyCommand } from "@/components/CopyCommand";
import { Decisions } from "@/components/Decisions";
import { ReportView } from "@/components/ReportView";
import { External, SiteFrame } from "@/components/SiteFrame";
import reportData from "@/data/report.json";
import { byArea, LEVELS, type Level, type Report } from "@/lib/report";
import { RAW_URL, REPOSITORY_URL, SCRIPT_URL, TESTS_URL } from "@/lib/site";

const report = reportData as Report;
const changes = report.findings.filter(({ change }) => change);
const date = new Date(report.created).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
const count = (level: Level) => report.findings.filter((finding) => finding.level === level).length;

const LIMITS: Array<{ title: string; text: string }> = [
  { title: "Your files and games stay yours", text: "Repeated downloads are listed, never deleted. Installed games are not even opened." },
  { title: "Security settings are only explained", text: "The script names the problem and the place in Windows where you can change it. It does not flip such switches itself." },
  { title: "What can be saved is saved first", text: "Old registry values and your old PATH go into a log, driver packages into a backup folder." },
  { title: "Not checked is not fine", text: "If a check fails or needs administrator rights, the report says so instead of showing a green tick." },
];

export function Home() {
  return (
    <SiteFrame>
      <div className="pt-8 pb-10 sm:pt-14 sm:pb-14">
        <h1 className="max-w-4xl text-[2.6rem] leading-[1.03] font-semibold tracking-tight sm:text-6xl lg:text-7xl">Tidy up Windows, one yes at a time</h1>
        <p className="mt-6 max-w-2xl text-lg leading-relaxed text-soft sm:text-xl sm:leading-relaxed">
          WinSystemAudit is a PowerShell script that looks through your PC, explains what it found and changes only what you confirm. Try it here.
        </p>
      </div>

      <Decisions findings={changes} />
      <p className="mt-5 max-w-3xl text-sm leading-relaxed text-soft">
        These are real findings from a test machine at GitHub, which was given a few typical leftovers beforehand. On this page nothing is changed, whatever you answer.
      </p>

      <section id="install" className="pt-24 sm:pt-36">
        <h2 className="max-w-3xl text-3xl font-semibold tracking-tight sm:text-5xl">Read it first, then run it</h2>
        <p className="mt-5 max-w-2xl text-lg leading-relaxed text-soft">
          It is one text file for Windows 10 and 11. No installation, no other programs, and nothing is sent anywhere.
        </p>
        <ol className="mt-10 grid grid-cols-1 gap-y-9">
          <li className="grid grid-cols-1 items-start gap-x-12 gap-y-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.9fr)]">
            <div><h3 className="text-2xl font-semibold">Download</h3><p className="mt-2 leading-relaxed text-soft">In PowerShell, or <External href={SCRIPT_URL}>from GitHub</External>.</p></div>
            <CopyCommand command={`Invoke-WebRequest ${RAW_URL} -OutFile WinSystemAudit.ps1`} />
          </li>
          <li className="grid grid-cols-1 items-start gap-x-12 gap-y-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.9fr)]">
            <div><h3 className="text-2xl font-semibold">Read</h3><p className="mt-2 leading-relaxed text-soft">Never run a script from the internet that you have not looked at. This one is written to be read.</p></div>
            <CopyCommand command="notepad WinSystemAudit.ps1" />
          </li>
          <li className="grid grid-cols-1 items-start gap-x-12 gap-y-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.9fr)]">
            <div><h3 className="text-2xl font-semibold">Run</h3><p className="mt-2 leading-relaxed text-soft">Bypass applies to this one start and leaves the setting of your PC alone. As administrator, a few more checks are possible.</p></div>
            <CopyCommand command="powershell -ExecutionPolicy Bypass -File .\WinSystemAudit.ps1" />
          </li>
        </ol>
      </section>

      <section id="report" className="pt-24 sm:pt-36">
        <h2 className="max-w-3xl text-3xl font-semibold tracking-tight sm:text-5xl">What it looks at</h2>
        <p className="mt-5 max-w-2xl text-lg leading-relaxed text-soft">
          The whole report of the same test machine from {date}: {report.findings.length} findings, {count("high")} of them serious. A test machine is set up loosely on purpose, so the list is longer than on most PCs.
        </p>
        <p className="mt-6 flex flex-wrap gap-x-6 gap-y-2 text-[0.9375rem]">
          {(["high", "medium", "low"] as const).map((level) => (
            <span key={level} className="flex items-center gap-2.5"><span className={`size-3 rounded-full ${LEVELS[level].dot}`} />{LEVELS[level].label}</span>
          ))}
        </p>
        <ReportView areas={byArea(report)} />
        <p className="mt-6 max-w-2xl leading-relaxed text-soft">
          On a PC of your own it also looks for replaced driver packages, unused VS Code extensions, unfinished Steam downloads, large virtual disks and files you downloaded twice.
          The <External href={`${REPOSITORY_URL}#what-it-checks`}>full list</External> is on GitHub.
        </p>
      </section>

      <section className="pt-24 sm:pt-36">
        <h2 className="max-w-3xl text-3xl font-semibold tracking-tight sm:text-5xl">Lines it does not cross</h2>
        <dl className="mt-12 grid gap-x-14 gap-y-10 md:grid-cols-2">
          {LIMITS.map(({ title, text }) => (
            <div key={title}><dt className="font-display text-2xl font-semibold">{title}</dt><dd className="mt-3 text-lg leading-relaxed text-soft">{text}</dd></div>
          ))}
        </dl>
        <p className="mt-12 max-w-2xl text-lg leading-relaxed">
          <External href={TESTS_URL}>Tests</External> check this on every change to the script, including one that confirms every change on a real Windows machine and then looks at what happened.
        </p>
      </section>

      <section className="grid gap-x-14 gap-y-6 pt-24 sm:pt-32 lg:grid-cols-[1fr_1.6fr]">
        <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">What it is not</h2>
        <ul className="space-y-4 text-lg leading-relaxed text-soft">
          <li>It is not a virus scanner. A short report does not prove that a PC is clean or secure.</li>
          <li>It is not a tuning tool. It frees space and removes dead entries, but it will not make your games faster.</li>
          <li>It is not for everything. It knows the usual places, not every program.</li>
        </ul>
      </section>
    </SiteFrame>
  );
}
