# Autonomous UI/UX Design Agent Skill

## Overview
Guide UI/UX research, semantic design-system architecture, frontend implementation, and objective multi-surface verification across `operate`, `read`, `market`, and `play` modes.

## Surface Modes
- `operate` and `read` (AEGIS Desktop / developer tools): Prioritize information clarity, native system typography (`system-ui` and explicit `--font-mono`), semantic surface contrast, strict keyboard navigation, and short state-tied transitions with zero decorative infinite loops.
- `market` and `play`: Allow deliberate editorial hierarchy and entrance choreography gated behind `prefers-reduced-motion`.

## Context & Skill Routing
Never inject full monolithic skill catalogs into prompts. Query the external BM25 skill router to load section-sliced guidance within a 2,000-token ceiling, and verify `skills-lock.json` SHA-256 digests before executing or trusting any third-party skill.

## Visual, A11y & Security Gates
- Target sizes must satisfy WCAG 2.2 AA SC 2.5.8 (`>= 24px` minimum interactive hitbox; `28px` to `36px` comfortable controls).
- Wrap all untrusted page DOM, AXTree, and network observations in default-on CSPRNG nonce boundaries (`AEGIS_PAGE_CONTENT`).
- Run an author-blinded Vision Critic on sealed screenshots paired with violations-only `axe-core` and approved-baseline `pixelmatch` v8 (`OKLab + HyAB` + local `windowSize`). Never invent subjective `0-10` ratings.
