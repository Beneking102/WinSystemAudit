// Every page as finished HTML. Only the start page needs JavaScript in the browser.

import { StrictMode, type ReactNode } from "react";
import { renderToString } from "react-dom/server";
import { Home } from "./pages/Home";
import { NotFound } from "./pages/NotFound";
import { Privacy } from "./pages/Privacy";

export interface Page {
  file: string;
  /** Public address, missing for pages that should not be found by search engines. */
  path?: string;
  title: string;
  description: string;
  html: string;
  interactive: boolean;
}

const html = (page: ReactNode) => renderToString(<StrictMode>{page}</StrictMode>);

export const pages: Page[] = [
  {
    file: "index.html",
    path: "/",
    title: "WinSystemAudit: tidy up Windows, one yes at a time",
    description:
      "A readable PowerShell script that looks through a Windows PC, explains what it found and changes only what you confirm. No installation, nothing is sent anywhere.",
    html: html(<Home />),
    interactive: true,
  },
  {
    file: "privacy.html",
    path: "/privacy",
    title: "Privacy | WinSystemAudit",
    description: "Which data this website processes, in English and German.",
    html: html(<Privacy />),
    interactive: false,
  },
  {
    file: "404.html",
    title: "Page not found | WinSystemAudit",
    description: "This page does not exist.",
    html: html(<NotFound />),
    interactive: false,
  },
];
