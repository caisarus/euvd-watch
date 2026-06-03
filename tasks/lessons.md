# Lessons Learned

Append a lesson here after ANY correction from the user, with a concrete rule that prevents the same mistake. Review at session start.

Format per entry:

```
## YYYY-MM-DD: Short title

### Lesson: One-line rule
- **What happened**: ...
- **Rule**: ...
- **Evidence**: ...
```

---

## 2026-06-03: CLAUDE.md was a mis-copied template

### Lesson: When seeding a new project's CLAUDE.md from another project, rewrite the project-specific half — don't ship the donor's identity
- **What happened**: euvd-watch's `CLAUDE.md` was copied from Cuantic Scent (Flask e-commerce). The whole identity, tech stack, key files, and the "On Every Git Push" memory path still referred to Cuantic — wrong for a Python supply-chain/CRA CLI.
- **Rule**: After copying infra from another workspace project, immediately rewrite Project Identity, Tech Stack, Key Files, Development, Security, and any per-project paths (memory dir, log paths) to match the new project. Keep only the generic workflow/orchestration sections.
- **Evidence**: `git grep -i cuantic` and `git grep -i "Flask"` in euvd-watch returned hits in `CLAUDE.md` despite it being a Typer/httpx project.
