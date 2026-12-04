#!/bin/bash
# Install Plugin Guard: copy the plugin into the Omarchy shell's plugin folder
# (unless this is already the installed copy, as after `omarchy plugin add`),
# enable it, and link the plugin-guard command into ~/.local/bin.
#
# It also offers two changes to your own configuration, and makes each only
# with your consent: a line in ~/.bashrc that routes typed
# `omarchy plugin add|update` through Plugin Guard, and, on Omarchy versions
# that have pre-install hooks, Plugin Guard as those hooks. In a terminal it
# asks; otherwise it makes neither change unless --bashrc or --hooks says to.
#
# In a terminal it also looks for local model servers (llama-server, Ollama,
# LM Studio, vLLM) on this computer and on your other Tailscale devices, and
# asks before adding each one it finds to Plugin Guard's settings.
# --find-models adds every one found without asking; --no-find-models skips
# the search. Without a terminal it does not search.
# Re-run after editing to update the installed copy; the shell hot-reloads it.
#
#   ./install.sh [bar-section]            default section: right
#   ./install.sh --bashrc --hooks         make both changes without asking
#   ./install.sh --no-bashrc --no-hooks   make neither, without asking
#   ./install.sh --no-find-models         do not look for local model servers
set -euo pipefail

src="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
id="io.github.mattwolfgang.plugin-guard"
dest="$HOME/.config/omarchy/plugins/$id"
section=right
bashrc=ask
hooks=ask
models=ask
for arg in "$@"; do
  case $arg in
    --bashrc) bashrc=yes ;;
    --no-bashrc) bashrc=no ;;
    --hooks) hooks=yes ;;
    --no-hooks) hooks=no ;;
    --find-models) models=yes ;;
    --no-find-models) models=no ;;
    -*) echo "install.sh: unknown option $arg" >&2; exit 1 ;;
    left|centerBegin|center|centerEnd|tray|right) section=$arg ;;
    *) echo "install.sh: unknown bar section '$arg' (expected left, centerBegin, center, centerEnd, tray, or right)" >&2; exit 1 ;;
  esac
done

# Ask once in a terminal; without one, "ask" means no.
consent() {
  local choice=$1 question=$2 answer
  [[ $choice == yes ]] && return 0
  [[ $choice == no ]] && return 1
  [[ -t 0 && -t 1 ]] || return 1
  read -r -p "$question [y/N] " answer || return 1
  [[ $answer == [yY] || $answer == [yY][eE][sS] ]]
}

timeout -k 5 120 omarchy plugin validate "$src"

dest_backup=""
install_succeeded=0
rollback_dest() {
  if [[ -n $dest_backup && -f "$dest_backup/manifest.json" ]]; then
    python3 -I - "$dest_backup/manifest.json" <<'PY'
import hashlib, json, os, secrets, stat, sys
uid = os.getuid()
def pin_dir(path):
  parts = [p for p in os.path.abspath(path).split("/") if p]
  fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
  try:
    for i, part in enumerate(parts):
      nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
      os.close(fd); fd = nfd
      st = os.fstat(fd)
      if i == len(parts) - 1:
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or (st.st_mode & 0o022):
          raise OSError("untrusted dir")
      else:
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid):
          raise OSError("untrusted ancestor")
        if (st.st_mode & 0o022) and not (st.st_uid == 0 and (st.st_mode & stat.S_ISVTX)):
          raise OSError("writable ancestor")
    out = fd; fd = -1; return out
  finally:
    if fd >= 0: os.close(fd)

m = json.load(open(sys.argv[1], encoding="utf-8"))
errors = []
for entry in reversed(m.get("files", [])):
  dst = entry["dst"]
  dfd = -1
  try:
    dfd = pin_dir(os.path.dirname(dst))
    name = os.path.basename(dst)
    try:
      fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dfd)
      try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
          continue
        with os.fdopen(fd, "rb") as f:
          fd = -1
          cur = f.read(4 * 1024 * 1024 + 1)
      finally:
        if fd >= 0: os.close(fd)
    except FileNotFoundError:
      continue
    if hashlib.sha256(cur).hexdigest() != entry["sha"]:
      errors.append(f"preserving {dst} (modified concurrently)")
      continue
    if entry["existed"] and entry.get("backup"):
      orig = open(entry["backup"], "rb").read()
      tmp = ".pg-rb-" + secrets.token_hex(8)
      tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dfd)
      try:
        os.fchmod(tfd, entry["orig_mode"])
        with os.fdopen(tfd, "wb") as f:
          tfd = -1; f.write(orig); f.flush()
        os.replace(tmp, name, src_dir_fd=dfd, dst_dir_fd=dfd)
      except BaseException:
        if tfd >= 0: os.close(tfd)
        try: os.unlink(tmp, dir_fd=dfd)
        except OSError: pass
        raise
    else:
      os.unlink(name, dir_fd=dfd)
  except OSError as exc:
    errors.append(f"{dst}: {exc}")
  finally:
    if dfd >= 0: os.close(dfd)
for d in reversed(m.get("created_dirs", [])):
  try: os.rmdir(d)
  except OSError: pass
if errors:
  print("install.sh rollback warnings: " + "; ".join(errors), file=sys.stderr)
  sys.exit(1)
PY
  fi
}
cleanup_on_exit() {
  local rc=$?
  if (( install_succeeded == 0 )) && [[ -n $dest_backup && -f "$dest_backup/manifest.json" ]]; then
    if rollback_dest; then
      rm -rf "$dest_backup"
    else
      echo "install.sh: rollback incomplete; backups retained at $dest_backup" >&2
    fi
  elif [[ -n $dest_backup && -d $dest_backup ]]; then
    rm -rf "$dest_backup"
  fi
  return "$rc"
}
trap cleanup_on_exit EXIT

if [[ $(realpath -m "$src") != $(realpath -m "$dest") ]]; then
  dest_backup="$(mktemp -d)"
  chmod 0700 "$dest_backup"
  python3 -I - "$src" "$dest" "$dest_backup" <<'PY'
import glob, hashlib, json, os, secrets, stat, sys

src, dest, backup_dir = sys.argv[1:4]
uid = os.getuid()
LIMIT = 4 * 1024 * 1024

def fail(msg):
  sys.exit("install.sh: " + msg)

pinned = {}
created_dirs = []

def pin_dir(path, create=False):
  norm = os.path.abspath(path)
  if norm in pinned:
    return pinned[norm]
  parts = [p for p in norm.split("/") if p]
  fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
  cur_path = ""
  try:
    for idx, part in enumerate(parts):
      cur_path = cur_path + "/" + part
      is_last = idx == len(parts) - 1
      try:
        nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
      except FileNotFoundError:
        if not create:
          fail(cur_path + " is missing")
        os.mkdir(part, 0o755, dir_fd=fd)
        created_dirs.append(cur_path)
        nfd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
      except OSError as exc:
        fail(cur_path + " is not a safe directory: " + str(exc))
      os.close(fd); fd = nfd
      st = os.fstat(fd)
      if is_last:
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != uid or (st.st_mode & 0o022):
          fail(cur_path + " must be a real directory owned by you and writable only by you")
      else:
        if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, uid):
          fail(cur_path + " must be a real trusted directory")
        if (st.st_mode & 0o022) and not (st.st_uid == 0 and (st.st_mode & stat.S_ISVTX)):
          fail(cur_path + " must not be writable by others")
    pinned[norm] = fd; fd = -1
    return pinned[norm]
  finally:
    if fd >= 0: os.close(fd)

def read_reg(path, dir_fd=None, require_owned=False):
  fd = -1
  try:
    if dir_fd is not None:
      fd = os.open(os.path.basename(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dir_fd)
    else:
      fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
      fail(path + " is not a regular file")
    if require_owned and (st.st_uid != uid or st.st_mode & 0o022):
      fail(path + " must be a regular file owned by you and writable only by you")
    with os.fdopen(fd, "rb") as f:
      fd = -1
      data = f.read(LIMIT + 1)
  except OSError as exc:
    fail(path + " could not be read: " + str(exc))
  finally:
    if fd >= 0: os.close(fd)
  if len(data) > LIMIT:
    fail(path + " exceeds size limit")
  return data, stat.S_IMODE(st.st_mode), (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, hashlib.sha256(data).hexdigest())

try:
  pin_dir(os.path.dirname(os.path.abspath(dest)), create=True)
  pin_dir(dest, create=True)
  for sub in ("bin", "i18n", "shell", "hooks"):
    pin_dir(os.path.join(dest, sub), create=True)

  specs = [
    (os.path.join(src, "manifest.json"), os.path.join(dest, "manifest.json"), 0o644),
    (os.path.join(src, "LICENSE"), os.path.join(dest, "LICENSE"), 0o644),
    (os.path.join(src, "install.sh"), os.path.join(dest, "install.sh"), 0o755),
    (os.path.join(src, "bin", "plugin-guard"), os.path.join(dest, "bin", "plugin-guard"), 0o755),
    (os.path.join(src, "shell", "omarchy-plugin-guard.bash"), os.path.join(dest, "shell", "omarchy-plugin-guard.bash"), 0o644),
  ] + [
    (p, os.path.join(dest, os.path.basename(p)), 0o644)
    for p in sorted(glob.glob(os.path.join(src, "*.qml")))
  ] + [
    (p, os.path.join(dest, "i18n", os.path.basename(p)), 0o644)
    for p in sorted(glob.glob(os.path.join(src, "i18n", "*.json")))
  ] + [
    (p, os.path.join(dest, "hooks", os.path.basename(p)), 0o755)
    for p in sorted(glob.glob(os.path.join(src, "hooks", "plugin-pre-*")))
  ]

  plan = []
  for idx, (s_path, d_path, mode) in enumerate(specs):
    data, _, _ = read_reg(s_path, require_owned=False)
    dfd = pin_dir(os.path.dirname(d_path), create=False)
    name = os.path.basename(d_path)
    existed = True
    try:
      os.lstat(name, dir_fd=dfd)
    except FileNotFoundError:
      existed = False
    orig_data, orig_mode, orig_fp = (None, None, None)
    target_mode = mode
    if existed:
      orig_data, orig_mode, orig_fp = read_reg(d_path, dir_fd=dfd, require_owned=True)
      target_mode = (orig_mode | (0o100 if (mode & 0o100) else 0)) & ~0o022
      bk = os.path.join(backup_dir, f"{idx}.bak")
      with open(bk, "wb") as f:
        f.write(orig_data)
    else:
      bk = None
    plan.append({
      "dst": d_path, "dfd": dfd, "name": name, "data": data, "mode": target_mode,
      "existed": existed, "orig_data": orig_data, "orig_mode": orig_mode,
      "orig_fp": orig_fp, "backup": bk, "sha": hashlib.sha256(data).hexdigest(), "tmp": None,
    })

  # Write rollback manifest BEFORE the first replacement so interruption at any
  # point preserves backups and rollback metadata.
  manifest = {
    "created_dirs": created_dirs,
    "files": [
      {"dst": e["dst"], "existed": e["existed"], "orig_mode": e["orig_mode"],
       "backup": e["backup"], "sha": e["sha"]}
      for e in plan
    ],
  }
  with open(os.path.join(backup_dir, "manifest.json"), "w", encoding="utf-8") as f:
    json.dump(manifest, f)

  for entry in plan:
    tmp = ".pg-stage-" + secrets.token_hex(8)
    tfd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=entry["dfd"])
    try:
      os.fchmod(tfd, entry["mode"])
      with os.fdopen(tfd, "wb") as f:
        tfd = -1; f.write(entry["data"]); f.flush()
    except BaseException:
      if tfd >= 0: os.close(tfd)
      try: os.unlink(tmp, dir_fd=entry["dfd"])
      except OSError: pass
      raise
    entry["tmp"] = tmp

  try:
    for entry in plan:
      if entry["existed"]:
        _, _, cur_fp = read_reg(entry["dst"], dir_fd=entry["dfd"], require_owned=True)
        if cur_fp != entry["orig_fp"]:
          fail(entry["dst"] + " changed concurrently during installation")
      else:
        try:
          os.lstat(entry["name"], dir_fd=entry["dfd"])
          fail(entry["dst"] + " appeared concurrently during installation")
        except FileNotFoundError:
          pass
      os.replace(entry["tmp"], entry["name"], src_dir_fd=entry["dfd"], dst_dir_fd=entry["dfd"])
      entry["tmp"] = None
  finally:
    for entry in plan:
      if entry["tmp"]:
        try: os.unlink(entry["tmp"], dir_fd=entry["dfd"])
        except OSError: pass
finally:
  for dfd in pinned.values():
    try: os.close(dfd)
    except OSError: pass
PY
fi

# A first install is a new folder the shell may not have scanned yet. The
# shell can be busy hot-reloading the files just copied, so retry briefly.
for _ in 1 2 3 4 5; do
  timeout -k 2 10 omarchy-shell shell rescanPlugins >/dev/null 2>&1 && break
  sleep 1
done

# The rescan finishes after rescanPlugins returns, and enabling a plugin the
# shell does not know yet fails, so wait (up to 10 s) for it to be listed.
state=unknown
for _ in {1..40}; do
  state="$(timeout -k 2 10 omarchy plugin list --json 2>/dev/null | head -c 4194304 | python3 -I -c '
import json, sys
p = next((p for p in json.load(sys.stdin) if p.get("id") == sys.argv[1]), None)
print("unknown" if p is None else "enabled" if p.get("enabled") else "disabled")
' "$id" 2>/dev/null)" || state=unknown
  [[ $state == unknown ]] || break
  sleep 0.25
done

if [[ $state != enabled ]]; then
  timeout -k 5 60 omarchy plugin enable "$id" --section "$section"
fi

# Plugin files are installed and enabled; mark transaction committed before
# non-fatal setup-state and optional user-config links/edits so a later
# failure never rolls back plugin files while leaving shell.json enabled.
install_succeeded=1

# The widget reminds the user to run this script until it has run.
python3 -I "$dest/bin/plugin-guard" setup-state done || \
  echo "Warning: could not record setup-state; plugin is still installed and enabled." >&2

mkdir -p "$HOME/.local/bin"
bin_link="$HOME/.local/bin/plugin-guard"
if [[ -e $bin_link && ! -L $bin_link ]]; then
  echo "Warning: $bin_link already exists and is not a symlink; leaving it untouched." >&2
elif [[ -L $bin_link && $(readlink -f "$bin_link" 2>/dev/null || true) != "$dest/bin/plugin-guard" && $(readlink "$bin_link" 2>/dev/null || true) != *"/io.github.mattwolfgang.plugin-guard/bin/plugin-guard" ]]; then
  echo "Warning: $bin_link points elsewhere; leaving it untouched." >&2
else
  ln -sfn "$dest/bin/plugin-guard" "$bin_link"
fi

if [[ $bashrc != no ]]; then
  if [[ -L $HOME/.bashrc || ( -e $HOME/.bashrc && ! -f $HOME/.bashrc ) ]]; then
    echo "Warning: ~/.bashrc is a symlink or not a regular file; leaving it untouched." >&2
  elif [[ -f $HOME/.bashrc ]] && timeout -k 2 5 head -c 4194304 "$HOME/.bashrc" | grep -qF "omarchy-plugin-guard.bash" 2>/dev/null; then
    : # Already added on an earlier run.
  elif consent "$bashrc" "Add a line to ~/.bashrc so typed 'omarchy plugin add|update' commands are scanned first?"; then
    printf -v line '[[ -r %q ]] && source %q' "$dest/shell/omarchy-plugin-guard.bash" "$dest/shell/omarchy-plugin-guard.bash"
    printf '\n# Plugin Guard: scan plugins typed into `omarchy plugin add|update` first\n%s\n' "$line" >>"$HOME/.bashrc"
    echo "Added Plugin Guard to ~/.bashrc; open a new terminal for it to take effect. Remove that line to undo it."
  fi
fi

# Omarchy versions with a blocking pre-install hook (omarchy-hook-gate) check
# every install and update before it lands, including those other tools make.
if [[ $hooks != no ]] && command -v omarchy-hook-gate >/dev/null 2>&1; then
  if [[ -e $HOME/.config/omarchy/hooks/plugin-pre-install.d/plugin-guard ]] ||
    consent "$hooks" "Register Plugin Guard as Omarchy's plugin pre-install and pre-update hook?"; then
    for hook in plugin-pre-install plugin-pre-update; do
      mkdir -p "$HOME/.config/omarchy/hooks/$hook.d"
      ln -sfn "$dest/hooks/$hook" "$HOME/.config/omarchy/hooks/$hook.d/plugin-guard"
    done
    echo "Plugin Guard is Omarchy's plugin pre-install and pre-update hook. Delete ~/.config/omarchy/hooks/plugin-pre-*.d/plugin-guard to undo it."
  fi
fi

# Local model servers: ask before probing this computer and your other
# Tailscale devices, unless --find-models explicitly authorized discovery.
if [[ $models == yes ]]; then
  timeout -k 5 120 python3 -I "$dest/bin/plugin-guard" endpoints discover --add || true
elif consent "$models" "Search this computer and your online Tailscale devices for OpenAI-compatible model servers (ports 8080, 11434, 1234, 8000)?"; then
  # No time limit while it waits for answers; the search itself is bounded.
  python3 -I "$dest/bin/plugin-guard" endpoints discover --ask || true
fi

echo "Installed $id to $dest"
echo "Command: $HOME/.local/bin/plugin-guard"
