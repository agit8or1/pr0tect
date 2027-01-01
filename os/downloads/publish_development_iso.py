"""Publish only an evidence-pinned, verified development ISO as a prerelease."""
import base64
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

REPO = "agit8or1/pr0tect"
BRANCH = "dev/rc1-operator-experience-33"
CHECKS = (
    "Build {n} unsigned development ISO",
    "Independent Build {n} GitHub readback",
    "Build {n} dual-NIC network lifecycle",
    "Build {n} real firewall and blacklist traffic",
    "Build {n} default local VGA console",
    "Build {n} invalid update signature rejection",
    "Build {n} installed source report lifecycle",
    "Build {n} installer disk safety acceptance",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def validate(m):
    require(m.get("schema") == 1 and type(m.get("build")) is int and m["build"] > 0, "invalid version")
    require(re.fullmatch(r"[0-9a-f]{40}", m["source"]), "invalid source")
    ids = []
    for key in ("iso", "checksum"):
        a = m[key]
        require(type(a["artifact"]) is int and a["artifact"] > 0, "invalid artifact ID")
        require(type(a["size"]) is int and 0 < a["size"] < 2_000_000_000, "invalid asset size")
        require(re.fullmatch(r"[0-9a-f]{64}", a["sha256"]), "invalid asset digest")
        ids.append(a["artifact"])
    require(len(set(ids)) == 2, "duplicate artifact IDs")
    checks = m["checks"]
    require([c["name"] for c in checks] == [s.format(n=m["build"]) for s in CHECKS], "missing required evidence")
    require(checks[0]["source"] == m["source"], "build source mismatch")
    require(all(type(c["id"]) is int and c["id"] > 0 and re.fullmatch(r"[0-9a-f]{40}", c["source"]) for c in checks), "invalid evidence identity")
    require(len({c["id"] for c in checks}) == len(checks), "duplicate evidence runs")


def gh(*args, **kwargs):
    return subprocess.run(["gh", *args], check=True, **kwargs)


def api(path):
    return json.loads(gh("api", f"repos/{REPO}/{path}", stdout=subprocess.PIPE).stdout)


def release_list():
    raw = gh("api", "--paginate", f"repos/{REPO}/releases?per_page=100", stdout=subprocess.PIPE).stdout.decode()
    decoder = json.JSONDecoder()
    while raw.strip():
        page, end = decoder.raw_decode(raw.lstrip())
        require(isinstance(page, list), "invalid release response")
        yield from page
        raw = raw.lstrip()[end:]


def check_tag(tag, source, required=False):
    matches = [r for r in api(f"git/matching-refs/tags/{tag}") if r["ref"] == f"refs/tags/{tag}"]
    require(len(matches) <= 1 and (matches or not required), "missing or ambiguous release tag")
    if matches:
        obj = matches[0]["object"]
        if obj["type"] == "tag":
            obj = api(f"git/tags/{obj['sha']}")["object"]
        require(obj["type"] == "commit" and obj["sha"] == source, "release tag points at a different source")


def checked_release(release, m, names):
    require(release["target_commitish"] == m["source"] and release["prerelease"], "release identity mismatch")
    assets = {a["name"]: a for a in release["assets"]}
    require(set(assets) == set(names), "release assets missing or unexpected")
    for name, key in zip(names, ("iso", "checksum")):
        a, expected = assets[name], m[key]
        require(a["state"] == "uploaded" and a["size"] == expected["size"] and
                a["digest"] == "sha256:" + expected["sha256"], f"release asset verification failed: {name}")


def unpack(download, target, expected):
    if zipfile.is_zipfile(download):
        with zipfile.ZipFile(download) as z:
            require(z.namelist() == [target.name] and z.infolist()[0].file_size == expected["size"], "unexpected artifact archive")
            with z.open(target.name) as src, target.open("xb") as out:
                shutil.copyfileobj(src, out)
    else:
        download.rename(target)
    require(target.stat().st_size == expected["size"] and sha(target) == expected["sha256"], f"artifact verification failed: {target.name}")


INDEX_PATH = "os/downloads/README.md"
INDEX_BEGIN = "<!-- BEGIN VERIFIED DEVELOPMENT DOWNLOAD -->"
INDEX_END = "<!-- END VERIFIED DEVELOPMENT DOWNLOAD -->"


def render_index(document, m):
    """Replace only the maintained download block; never regress its build."""
    require(document.count(INDEX_BEGIN) == document.count(INDEX_END) == 1, "missing or ambiguous download index markers")
    before, rest = document.split(INDEX_BEGIN, 1)
    old, after = rest.split(INDEX_END, 1)
    current = re.search(r"^## Latest verified development ISO — Build (\d+)$", old, re.MULTILINE)
    require(current is not None and int(current[1]) <= m["build"], "download index would regress")
    n = m["build"]
    prefix = f"https://github.com/{REPO}/releases"
    block = (
        f"\n## Latest verified development ISO — Build {n}\n\n"
        f"**[Download pr0tect-os-{n}.iso]({prefix}/download/os-build-{n}/pr0tect-os-{n}.iso)**"
        f" · [SHA256SUMS-{n}]({prefix}/download/os-build-{n}/SHA256SUMS-{n})"
        f" · [Release and test evidence]({prefix}/tag/os-build-{n})\n\n"
        f"Size: {m['iso']['size']:,} bytes. SHA-256: `{m['iso']['sha256']}`.\n\n"
        "Unsigned development installer; isolated disposable blank lab disks only. "
        "Not RC1, production, or an in-place update. Runtime update signature verification remains mandatory.\n"
    )
    return before + INDEX_BEGIN + block + INDEX_END + after


def update_index(m):
    """Publish the stable front-page target only after verified release assets."""
    item = api(f"contents/{INDEX_PATH}?ref={BRANCH}")
    require(item.get("encoding") == "base64" and item.get("path") == INDEX_PATH, "invalid index response")
    document = base64.b64decode(item["content"]).decode("utf-8")
    updated = render_index(document, m)
    if updated == document:
        print("Download index already current")
        return
    body = {
        "message": f"Update verified development ISO download index to Build {m['build']}",
        "content": base64.b64encode(updated.encode("utf-8")).decode("ascii"),
        "sha": item["sha"], "branch": BRANCH,
    }
    # The expected file SHA prevents overwriting an intervening index edit.
    gh("api", "--method", "PUT", f"repos/{REPO}/contents/{INDEX_PATH}",
       "--input", "-", input=json.dumps(body).encode("utf-8"), stdout=subprocess.PIPE)
    confirmed = api(f"contents/{INDEX_PATH}?ref={BRANCH}")
    require(base64.b64decode(confirmed["content"]).decode("utf-8") == updated, "download index readback mismatch")
    print(f"Updated verified development download index: Build {m['build']}")


def main(m):
    validate(m)
    n = m["build"]
    names = (f"pr0tect-os-{n}.iso", f"SHA256SUMS-{n}")
    tag = f"os-build-{n}"
    for check in m["checks"]:
        run = api(f"actions/runs/{check['id']}")
        require(run["status"] == "completed" and run["conclusion"] == "success"
                and run["head_branch"] == BRANCH and run["head_sha"] == check["source"]
                and run["name"] == check["name"], f"unverified run {check['id']}")
    check_tag(tag, m["source"])
    releases = list(release_list())
    for r in releases:
        match = re.fullmatch(r"os-build-([0-9]+)", r["tag_name"])
        require(not (match and int(match[1]) > n and not r["draft"]), "a newer published build exists")
    existing = [r for r in releases if r["tag_name"] == tag]
    require(len(existing) <= 1, "ambiguous release")
    if existing:
        checked_release(existing[0], m, names)
        if not existing[0]["draft"]:
            check_tag(tag, m["source"], required=True)
            print(f"Already published and verified: {tag}")
            update_index(m)
            return
    # Verify the original artifact IDs, source run, size and digest before publishing.
    with tempfile.TemporaryDirectory() as work:
        folder = Path(work)
        for name, key in zip(names, ("iso", "checksum")):
            expected = m[key]
            a = api(f"actions/artifacts/{expected['artifact']}")
            require(not a["expired"] and a["name"] == name and a["workflow_run"]["id"] == m["checks"][0]["id"]
                    and a["digest"] == "sha256:" + expected["sha256"], "artifact metadata mismatch")
            download = folder / (name + ".download")
            with download.open("xb") as out:
                gh("api", f"repos/{REPO}/actions/artifacts/{expected['artifact']}/zip", stdout=out)
            unpack(download, folder / name, expected)
        require((folder / names[1]).read_text() == m["iso"]["sha256"] + "  " + names[0] + "\n", "checksum content mismatch")
        evidence = "\n".join(f"- {c['name']}: https://github.com/{REPO}/actions/runs/{c['id']}" for c in m["checks"])
        notes = (
            "Unsigned development ISO for isolated, disposable blank lab disks only. "
            "Not RC1, production, or an in-place update. No signed .p0u included. "
            "Runtime signature verification remains required. Verify SHA256SUMS before booting.\n\n"
            f"Source: {m['source']}\n\nVerification:\n{evidence}"
        )
        if not existing:
            gh("release", "create", tag, *(str(folder / name) for name in names),
               "--repo", REPO, "--target", m["source"], "--draft", "--prerelease",
               "--latest=false", "--title", f"pr0tect OS Build {n} — development ISO", "--notes", notes)
        candidates = [r for r in release_list() if r["tag_name"] == tag]
        require(len(candidates) == 1 and candidates[0]["draft"], "expected a single verified draft")
        checked_release(candidates[0], m, names)
        gh("release", "edit", tag, "--repo", REPO, "--draft=false", "--prerelease", "--latest=false")
        final = api(f"releases/tags/{tag}")
        require(not final["draft"], "release still a draft")
        checked_release(final, m, names)
        check_tag(tag, m["source"], required=True)
        print(f"Published and verified: {final['html_url']}")
        update_index(m)


if __name__ == "__main__":
    main(json.loads(Path(sys.argv[1]).read_text()))
