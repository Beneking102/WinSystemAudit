import { useEffect, useRef, useState } from "react";
import { formatSize, type Finding } from "@/lib/report";

type Answer = "yes" | "no";

/** Goes through the changes the way the script does: one question each, and nothing happens without a yes. */
export function Decisions({ findings }: { findings: Finding[] }) {
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [stopped, setStopped] = useState(false);
  const question = useRef<HTMLHeadingElement>(null);
  const moved = useRef(false);

  const current = stopped ? undefined : findings[answers.length];
  const allowed = findings.filter((_, index) => answers[index] === "yes");
  const freed = allowed.reduce((sum, { bytes }) => sum + bytes, 0);

  useEffect(() => {
    if (moved.current) question.current?.focus({ preventScroll: true });
  }, [answers.length, stopped]);

  const answer = (value: Answer) => { moved.current = true; setAnswers([...answers, value]); };
  const restart = () => { moved.current = true; setAnswers([]); setStopped(false); };

  return (
    <div className="grid overflow-hidden rounded-[1.75rem] question-panel lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
      <div className="flex min-h-[25rem] flex-col p-6 sm:p-9">
        {current ? (
          <>
            <p className="text-soft">{answers.length + 1} of {findings.length}{current.bytes > 0 && `, ${formatSize(current.bytes)}`}</p>
            <h2 ref={question} tabIndex={-1} className="mt-3 text-2xl leading-tight font-semibold wrap-anywhere outline-none sm:text-[2rem]">{current.title}</h2>
            <p className="mt-5 text-soft">If you say yes, this happens:</p>
            <p className="mt-2 rounded-2xl bg-mist px-4 py-3.5 font-mono text-[0.8125rem] leading-relaxed wrap-anywhere">{current.change}</p>
            {current.advice && <p className="mt-4 leading-relaxed text-soft">{current.advice}</p>}
            <div className="mt-auto flex flex-wrap gap-3 pt-7">
              <button type="button" className="action action-main min-w-24" onClick={() => answer("yes")}>Yes</button>
              <button type="button" className="action action-quiet min-w-24" onClick={() => answer("no")}>No</button>
              <button type="button" className="action text-soft hover:text-text" onClick={() => { moved.current = true; setStopped(true); }}>Stop here</button>
            </div>
          </>
        ) : (
          <>
            <h2 ref={question} tabIndex={-1} className="text-2xl leading-tight font-semibold outline-none sm:text-[2rem]">
              {allowed.length === 0 ? "Nothing was changed" : `${allowed.length} of ${findings.length} changes, as you decided`}
            </h2>
            <p className="mt-4 max-w-md leading-relaxed text-soft">
              {allowed.length === 0 ? "Without a yes, the script leaves everything as it is." : freed > 0 ? `That would free ${formatSize(freed)}. Everything else stays as it is.` : "Everything else stays as it is."}
            </p>
            <p className="mt-auto pt-7"><button type="button" className="action action-quiet" onClick={restart}>Start again</button></p>
          </>
        )}
      </div>
      <ol className="p-6 sm:p-9 lg:py-10" aria-label="Your decisions">
        {findings.map((finding, index) => {
          const given = answers[index];
          return (
            <li key={finding.title} className="flex items-baseline gap-3 py-2">
              <span className={`w-9 shrink-0 font-mono text-[0.8125rem] ${given === "yes" ? "font-semibold text-yes" : "text-soft"}`}>
                {given ?? (stopped ? "no" : <span className={`inline-block size-2.5 rounded-full border-2 ${finding === current ? "border-yes bg-yes" : "border-line"}`}><span className="sr-only">open</span></span>)}
              </span>
              <span className={`min-w-0 leading-snug wrap-anywhere ${given || finding === current ? "" : "text-soft"} ${given === "no" || (stopped && !given) ? "text-soft line-through decoration-line" : ""}`}>{finding.title}</span>
            </li>
          );
        })}
      </ol>
    </div>
  );
}
