/** A checklist with one open question. */
export function LogoMark({ className = "size-9" }: { className?: string }) {
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      <rect x="2" y="2" width="28" height="28" rx="8" fill="#17402a" />
      <path d="m8 11.5 2.2 2.2 4-4.4" fill="none" stroke="#c4f04d" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M18.5 11.5h5.5M18.5 20.5h5.5" stroke="#f3f8ec" strokeWidth="2.6" strokeLinecap="round" />
      <circle cx="11" cy="20.5" r="2.5" fill="none" stroke="#f3f8ec" strokeWidth="2.2" />
    </svg>
  );
}
