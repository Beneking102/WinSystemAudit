import { formatSize, LEVELS, type byArea } from "@/lib/report";

export function ReportView({ areas }: { areas: ReturnType<typeof byArea> }) {
  return (
    <div className="mt-10">
      {areas.map(({ name, facts, findings }) => (
        <section key={name} className="row grid grid-cols-1 gap-x-12 gap-y-5 py-9 lg:grid-cols-[minmax(0,1fr)_minmax(0,2.2fr)]">
          <h3 className="text-2xl leading-tight font-semibold">{name}</h3>
          <div>
            {findings.length > 0 && (
              <ul className="space-y-4">
                {findings.map((finding) => (
                  <li key={finding.title} className="grid grid-cols-[0.75rem_1fr] gap-x-3.5">
                    <span className={`mt-1.5 size-3 rounded-full ${LEVELS[finding.level].dot}`}><span className="sr-only">{LEVELS[finding.level].label}: </span></span>
                    <div>
                      <p className="font-medium wrap-anywhere">{finding.title}{finding.bytes > 0 && <span className="font-normal text-soft">, {formatSize(finding.bytes)}</span>}</p>
                      {finding.detail && <p className="mt-1 text-[0.9375rem] leading-relaxed wrap-anywhere text-soft">{finding.detail}</p>}
                    </div>
                  </li>
                ))}
              </ul>
            )}
            {facts.length > 0 && (
              <dl className={`grid grid-cols-1 gap-x-8 gap-y-1.5 text-[0.9375rem] sm:grid-cols-2 ${findings.length > 0 ? "mt-7" : ""}`}>
                {facts.map(({ name: label, value }, index) => (
                  <div key={label + index} className="flex flex-wrap gap-x-2"><dt className="text-soft">{label.replace(/:$/, "")}:</dt><dd className="wrap-anywhere">{value}</dd></div>
                ))}
              </dl>
            )}
          </div>
        </section>
      ))}
    </div>
  );
}
