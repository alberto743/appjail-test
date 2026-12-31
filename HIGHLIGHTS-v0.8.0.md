appjail 0.8.0

## Highlights

**Wayland apps run behind a filter.** Every app with a window on Wayland now talks to the compositor through a small proxy in a jail of its own. It hides the interfaces that capture the screen, type into other windows, read the clipboard in the background or control the desktop, and those appjail does not know. Apps that earlier versions refused to start on KDE Plasma and Cinnamon 6.8 now start without `full_wayland`.

**Faster starts.** A start compares the metadata of the stored AppImage and of its extracted files with those of the last full check, and hashes everything only when something differs or after 30 days. `appjail verify` runs the full check on demand.

**A review of the whole history.** Much of the work in this release went into checking what was already there. The next section says what the review found and what changes for you.

### The review

Every release from 0.1.0 to 0.7.3, and the work since then, was replayed as pull requests in a separate repository and reviewed by CodeRabbit, an automated reviewer. It reported 564 distinct problems. Each was checked against the current code, and 418 still applied, many of them in the documentation, the tests and the development tools. Of these, 403 are fixed, 7 are limits that the documentation states, and 8 were declined. The fixes were reviewed in turn, until a round found nothing serious.

Most problems fell into a few recurring kinds, so they were fixed by kind, in every place where each occurred. Each kind is now one of the [rules the code relies on](https://alberto743.github.io/appjail/develop/source-tour/#rules-the-code-relies-on), with an automatic check where one is possible. The main results:

- **Interrupted or failed changes.** A failed update puts back the previous version; what it cannot put back it tries to set aside, and says where. The catalog index changes in a single step, so an interruption leaves either the old catalog or the new one, never a mix.
- **Two commands at once.** A permission you revoke while an update is downloading stays revoked: a command that finds the app changed since it read it stops instead of overwriting the change.
- **Permissions.** Jails see only the system's certificate store and the OpenSSL configuration, no longer all of `/etc/ssl` and `/etc/pki`, which can hold private keys. Links are checked against the app's permissions again at launch. An error on the session bus stops a launch instead of skipping a check. A saved permission that a newer version refuses can still be removed.
- **Files and text from outside.** The AppImage or catalog file you add is opened once and copied from there, so it cannot be swapped after the check. File names and links that are not valid UTF-8 keep their exact bytes, and catalog entries with invalid text are refused.
- **Running apps.** What a start creates is cleaned up when a step fails, and a jail no longer outlives a launcher that died early. `remove` and `reset` refuse while the app itself still runs, even when its launcher is gone.
- **The window.** Closing it waits for a running command instead of cutting it off in the middle of an install.
- **Documentation and tests.** The pages state limits and exceptions next to the claims. Tests that could pass without testing anything were corrected, and about 300 were added. The full suite passes on Debian 13, Ubuntu 26.04 and Fedora 45.

An automated review does not prove that no problem is left. If you find a security problem, please [report it privately](https://github.com/alberto743/appjail/blob/main/SECURITY.md).

### Native prototypes, not shipped

The Wayland proxy exists twice: in Python, which appjail ships and runs, and as a C++ prototype. The tests give both the same input, fuzzed input included, and require the same output, byte for byte; both also ran in front of the compositors of Debian 13, Ubuntu 26.04 and Fedora 45. In our benchmark the C++ proxy uses about a quarter of the CPU time for the same data and starts in 1 ms instead of 14 ms. An app that draws at the display's rate gains nothing from that, so appjail stays in pure Python with nothing to compile. The C++ version is kept in case a real app is shown to lose frames.

The filter that cleans an app's terminal output has a C++ prototype too, about twelve times faster, kept for the same reason. Both are in [`native/`](https://github.com/alberto743/appjail/tree/main/native), outside the installed package, and the figures are in [Performance evidence](https://alberto743.github.io/appjail/develop/performance-evidence/).

### New commands and options

- `appjail verify [APP]`: check the stored AppImage and its extracted files in full, now.
- `appjail run APP --verbose`: say what the Wayland proxy hides from the app.
- `appjail run APP --unfiltered-wayland`: go without the proxy for one run, to find out whether it causes a problem.
- `appjail perms APP --rm-refused`: remove in one step the saved grants that this version refuses.

### What behaves differently

- An app that needs a hidden Wayland interface (a screenshot tool, a panel) starts, but that feature does not work. `appjail perms APP --allow full_wayland` shows the app what the compositor offers it; KDE Plasma still withholds some interfaces, such as screen casting.
- Behind the proxy, apps cannot take the keyboard focus through GNOME's `gtk_shell1`, even with `full_wayland`.
- An app that draws as fast as it can, without vsync, may lose some of its frame rate to the proxy when every CPU is busy (about a sixth in our measurement). On an idle machine, or at the display's rate, we measured no loss.

### After upgrading

- Run `appjail index update` once: the saved catalogs have a new layout and are fetched again.
- If you installed the `gh` helper (it checks build attestations), run `appjail tools install gh` once: until then an app at tier 1 cannot be updated.
- If you gave an app `full_wayland` only because it was refused before, take it back: `appjail perms APP --deny full_wayland`.
- Going back to 0.7 needs the saved state of that version.
