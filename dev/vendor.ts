// The globals the Argo CD UI exposes to extensions (see ui/src/app/index.tsx
// upstream), plus react-dom/client for the harness itself.
import * as React from "react";
import * as ReactDOM from "react-dom";
import * as ReactDOMClient from "react-dom/client";
import * as ReactJSXRuntime from "react/jsx-runtime";

Object.assign(window, { React, ReactDOM, ReactDOMClient, ReactJSXRuntime });
