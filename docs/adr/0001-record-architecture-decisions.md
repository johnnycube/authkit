# 1. Record architecture decisions

Date: 2026-11-28 · Status: accepted

## Context

authkit is embedded by several backends and handles credentials. Decisions about its security model must stay
visible to reviewers and to the applications that depend on it.

## Decision

We record significant decisions as numbered ADRs in `docs/adr/`, each with context, decision and consequences.

## Consequences

A change to a recorded decision needs a new ADR that supersedes the old one.
