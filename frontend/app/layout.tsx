import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
export const metadata:Metadata={title:"SENTINEL AI | Security Operations",description:"A defensive AI security operations centre for synthetic network telemetry, threat hunting and incident investigation.",applicationName:"SENTINEL AI"};
export default function RootLayout({children}:{children:ReactNode}){return <html lang="en"><body>{children}</body></html>;}
