"""Damaged inputs, failed downloads, shared directories and secrets: none of
them may end in a clean result, a lost file or a leak."""
import json
import os
import stat
import subprocess

from test_audit import AuditCase
from test_regressions import BASH, SCRIPT

BOM = b"\xef\xbb\xbf"
SHA = "0123456789abcdef0123456789abcdef01234567"
VULNERABLE = '{"dependencies":{"lodash":"4.17.20"}}'
LODASH = "pkg:npm/lodash@4.17.20?severity=high&ghsa=GHSA-private"

# GitHub in a directory: $FAKE_GITHUB/<owner>/<repo>/<files>. Every argument
# goes to curl.args and every POST body to posted.json; a repository listed in
# $FAKE_GITHUB/down answers 503.
FAKE_CURL = r'''#!/usr/bin/env bash
printf '%s\n' "$@" >> "$FAKE_LOG/curl.args"
url="" out="" code=false body=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift ;;
        -K) config=$(cat "$2"); printf '%s\n' "$config" >> "$FAKE_LOG/curl.config"
            value=$(printf '%s\n' "$config" | sed -n 's/^url = "\(.*\)"$/\1/p'); url="${value:-$url}"; shift ;;
        -w) code=true; shift ;;
        --data-binary) body=$(cat); shift ;;
        -D|-H|-X|--connect-timeout|--max-time) shift ;;
        -*) ;;
        *) url="$1" ;;
    esac
    shift
done
answer() { # <status> <body>
    if $code; then printf '%s\n%s' "$2" "$1"; return; fi
    [ "$1" = 200 ] || exit 22
    if [ -n "$out" ]; then printf '%s\n' "$2" > "$out"; else printf '%s\n' "$2"; fi
}
path="${url#https://*/}"
case "$url" in
    */maxgfr/package-checker.sh/*) answer 200 "$(cat "$FAKE_GITHUB/feed")" ;;
    https://api.github.com/orgs/*) answer 200 "$(cat "$FAKE_GITHUB/repos.json")" ;;
    https://api.github.com/repos/*/issues*)
        if [ -n "$body" ]; then
            printf '%s\n%s\n' "$url" "$body" >> "$FAKE_LOG/posted.json"
            answer 201 '{"html_url":"https://github.invalid/issue/1"}'
        else answer 200 '[]'; fi ;;
    https://api.github.com/repos/*)
        path="${path#repos/}"; repo=$(printf '%s' "$path" | cut -d/ -f1,2)
        if grep -qx "$repo" "$FAKE_GITHUB/down" 2>/dev/null; then answer 503 '{"message":"Unavailable"}'; exit; fi
        case "$path" in
            */branches/*) answer 200 '{"commit":{"sha":"SHA"}}' ;;
            */git/trees/*)
                files=$(cd "$FAKE_GITHUB/$repo" && find . -type f | sed 's|^\./\(.*\)|{"path":"\1","type":"blob"}|' | paste -sd, -)
                answer 200 "{\"tree\":[$files],\"truncated\":false}" ;;
            *) answer 200 '{"default_branch":"main","size":1}' ;;
        esac ;;
    https://raw.githubusercontent.com/*)
        repo=$(printf '%s' "$path" | cut -d/ -f1,2) file=$(printf '%s' "$path" | cut -d/ -f4-)
        [ "$file" != "${FAKE_BROKEN_FILE:-}" ] || exit 18
        answer 200 "$(cat "$FAKE_GITHUB/$repo/$file")" ;;
    *) answer 200 "$(cat "$FAKE_GITHUB/feed" 2>/dev/null)" ;;
esac
'''.replace("SHA", SHA)


class SafeCase(AuditCase):
    def setUp(self):
        super().setUp()
        self.github = self.root / "github"
        self.log = self.root / "log"
        self.log.mkdir()
        self.write("bin/curl", FAKE_CURL).chmod(0o755)
        self.write("bin/sleep", "#!/bin/sh\n").chmod(0o755)
        self.out = self.root / "packages"

    def repo(self, name, **files):
        for path, content in files.items():
            self.write(f"github/{name}/{path.replace('__', '.')}", content)

    def run_checker(self, *args, code, **env):
        env = {**os.environ, "PATH": str(self.root / "bin") + os.pathsep + os.environ["PATH"],
               "FAKE_GITHUB": str(self.github), "FAKE_LOG": str(self.log), "GITHUB_TOKEN": "DUMMY-TOKEN", **env}
        result = subprocess.run([BASH, str(SCRIPT), *map(str, args)], cwd=self.root, env=env, text=True,
                                capture_output=True, timeout=60)
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        return result.stdout + result.stderr

    def report(self):
        return json.loads((self.root / "out.json").read_text())


class GithubFetchTests(SafeCase):
    def test_directory_of_the_user_is_left_untouched(self):
        self.repo("test/demo", package__json=VULNERABLE)
        self.write("packages/demo/package.json", '{"name":"mine"}')
        self.write("packages/demo/notes", "keep me")
        for _ in range(2):
            output = self.run_checker("--github-repo", "test/demo", "--github-only", code=2)
            self.assertIn("packages/demo holds files that were not fetched by package-checker", output)
        self.assertEqual({p.name: p.read_text() for p in (self.out / "demo").iterdir()},
                         {"package.json": '{"name":"mine"}', "notes": "keep me"})
        self.assertEqual([p.name for p in self.out.iterdir()], ["demo"])

    def test_file_added_to_a_fetched_copy_is_kept(self):
        self.repo("test/demo", package__json=VULNERABLE)
        self.run_checker("--github-repo", "test/demo", "--github-only", code=0)
        self.write("packages/demo/sub/package.json", "{}")
        self.run_checker("--github-repo", "test/demo", "--github-only", code=2)
        self.assertTrue((self.out / "demo/sub/package.json").exists())

    def test_copies_made_by_older_versions_are_refreshed_unless_they_hold_more(self):
        self.repo("test/demo", package__json=VULNERABLE)
        self.write("packages/demo/.package-checker-fetch", "test/demo\n")
        self.write("packages/demo/old/yarn.lock", "")
        self.run_checker("--github-repo", "test/demo", "--github-only", code=0)
        self.assertFalse((self.out / "demo/old").exists())
        self.write("packages/demo/.package-checker-fetch", "test/demo\n")
        self.write("packages/demo/notes", "keep me")
        self.run_checker("--github-repo", "test/demo", "--github-only", code=2)
        self.assertTrue((self.out / "demo/notes").exists())

    def test_failed_download_keeps_the_previous_copy_whole(self):
        self.repo("test/demo", package__json=VULNERABLE, yarn__lock="# yarn lockfile v1\n")
        self.run_checker("--github-repo", "test/demo", "--github-only", code=0)
        before = {p.name: p.read_text() for p in (self.out / "demo").iterdir()}
        self.repo("test/demo", package__json="{}", yarn__lock="# yarn lockfile v1\n# new\n")
        self.run_checker("--github-repo", "test/demo", "--github-only", code=2, FAKE_BROKEN_FILE="yarn.lock")
        self.assertEqual({p.name: p.read_text() for p in (self.out / "demo").iterdir()}, before)
        self.assertEqual([p.name for p in self.out.iterdir()], ["demo"])

    def test_repository_without_project_file_leaves_no_older_copy(self):
        self.repo("test/demo", package__json=VULNERABLE)
        self.run_checker("--github-repo", "test/demo", "--github-only", code=0)
        (self.github / "test/demo/package.json").rename(self.github / "test/demo/README")
        self.run_checker("--github-repo", "test/demo", "--github-only", code=0)
        self.assertFalse((self.out / "demo").exists())

    def test_issue_holds_the_findings_of_its_own_repository_only(self):
        self.repo("test/private", package__json=VULNERABLE)
        self.repo("test/public", package__json='{"dependencies":{"axios":"1.0.0"}}')
        feed = self.feed(LODASH, "pkg:npm/axios@1.0.0?ghsa=GHSA-public")
        self.run_checker("--github-repo", "test/private", "--github-only", code=0)
        for mode in ("--create-single-issue", "--create-multiple-issues"):
            with self.subTest(mode=mode):
                (self.log / "posted.json").unlink(missing_ok=True)
                output = self.run_checker("--github-repo", "test/public", "--source", feed, mode, code=1)
                posted = (self.log / "posted.json").read_text()
                self.assertIn("repos/test/public/issues", posted)
                self.assertIn("GHSA-public", posted)
                self.assertNotIn("lodash", posted + output)
        self.repo("test/public", package__json="{}")
        self.run_checker("--github-repo", "test/public", "--source", feed, "--create-single-issue", code=0)

    def test_organization_scan_ignores_what_it_did_not_fetch(self):
        self.repo("test/demo", package__json='{"dependencies":{"axios":"1.0.0"}}')
        self.write("github/repos.json", '[{"name":"demo","full_name":"test/demo"}]')
        self.write("packages/other/package.json", VULNERABLE)
        self.assertNotIn("lodash", self.run_checker("--github-org", "test", "--source", self.feed(LODASH), code=0))

    def test_unavailable_repository_fails_a_fetch_only_run(self):
        self.repo("test/up", package__json=VULNERABLE)
        self.write("github/repos.json", '[{"name":"up","full_name":"test/up"},{"name":"down","full_name":"test/down"}]')
        self.write("github/down", "test/down\n")
        output = self.run_checker("--github-org", "test", "--github-only", code=3)
        self.assertIn("1 repository(ies) could not be fetched", output)
        self.assertNotIn("fetched successfully", output)
        self.assertTrue((self.out / "up/package.json").exists())


class SecretTests(SafeCase):
    def test_token_never_reaches_a_command_line(self):
        self.repo("test/demo", package__json=VULNERABLE, bun__lockb="binary")
        output = self.run_checker("--github-repo", "test/demo", "--source", self.feed(LODASH), "--create-single-issue",
                                  "--export-json", "out.json", code=1)
        self.assertNotIn("DUMMY", (self.log / "curl.args").read_text())
        # Sent all the same, to every GitHub request: tree, files and issue.
        requests = (self.log / "curl.args").read_text().count("https://")
        self.assertEqual((self.log / "curl.config").read_text().count('header = "Authorization: Bearer DUMMY-TOKEN"'), requests)
        self.assertNotIn("DUMMY", output + (self.root / "out.json").read_text())

    def test_source_url_secrets_are_hidden(self):
        self.project("4.17.20")
        self.write("package.json", VULNERABLE)
        self.write("github/feed", LODASH)
        url = "https://user:FAKE@feeds.example/list.purl?key=FAKE&FAKE#FAKE"
        output = self.run_checker("--source", url, "--export-json", "out.json", code=1)
        self.assertIn('url = "%s"' % url, (self.log / "curl.config").read_text())
        report = (self.root / "out.json").read_text()
        for text in (output, report, (self.log / "curl.args").read_text()):
            self.assertNotIn("FAKE", text)
        shown = "https://***@feeds.example/list.purl?key=***&***#***"
        self.assertIn("URL: " + shown, output)
        self.assertEqual([(s["origin"], s["origin_type"]) for s in self.report()["sources"]], [(shown, "remote")])
        self.write("github/feed", "not a feed")
        self.assertNotIn("FAKE", self.run_checker("--source", url, code=2))

    def test_real_curl_reads_the_private_values(self):
        # The quoting of the config file, checked by curl itself.
        self.write("a b.txt", "content\n")
        output = self.shell('curl_private \'X: quote " and \\ backslash\' "file://$PWD/a%20b.txt" -fsS')
        self.assertEqual(output, "content\n")

    def test_plain_urls_and_paths_are_printed_as_they_are(self):
        for value in ("https://feeds.example/a/list.purl", "./feeds/what?.purl", "https://feeds.example/@scope/list.json"):
            self.assertEqual(self.shell("redact_url '%s'; printf %%s \"$REDACTED_URL\"" % value), value)


class FeedTests(SafeCase):
    def test_unusable_download_never_replaces_a_feed(self):
        good = "pkg:npm/lodash@4.17.20\n"
        for answer in ("pkg:npm/lodash", "pkg:npm/lodash@4.17.20\npkg:npm/@scope/broken", "pkg:npm/lodash@?severity=high",
                       "<html>pkg:npm/lodash@1</html>", ""):
            with self.subTest(answer=answer):
                self.write("feeds/ghsa.purl", good)
                self.write("github/feed", answer)
                self.run_checker("--update-feeds", "--ecosystems", "npm", "--data-dir", "feeds", code=3)
                self.assertEqual((self.root / "feeds/ghsa.purl").read_text(), good)
        self.write("github/feed", "pkg:npm/@scope/ok@>=1.0.0 <2.0.0?severity=high\npkg:npm/%40scope/ok@1")
        self.run_checker("--update-feeds", "--ecosystems", "npm", "--data-dir", "feeds", code=0)
        self.assertIn("@scope/ok", (self.root / "feeds/ghsa.purl").read_text())

    def test_unusual_advisory_does_not_block_the_generated_feed(self):
        for name in ("demo", "odd?name"):
            self.write(f"advisories/{len(name)}.json", json.dumps({"id": "GHSA-" + name, "affected": [
                {"package": {"ecosystem": "npm", "name": name}, "versions": ["1.0.0"]}]}))
        self.shell('feed_emit_raw advisories ghsa \'{"npm":"npm"}\' result.purl')
        self.assertEqual((self.root / "result.purl").read_text(), "pkg:npm/demo@1.0.0?severity=unknown&ghsa=GHSA-demo&source=ghsa\n")

    def test_partly_read_advisories_never_make_a_feed(self):
        self.write("advisories/1.json", json.dumps({"id": "GHSA-demo", "affected": [
            {"package": {"ecosystem": "npm", "name": "demo"}, "versions": ["1.0.0"]}]}))
        self.shell('cat() { command cat "$@"; case "$*" in *part.*) return 1 ;; esac; }; '
                   'feed_emit_raw advisories ghsa \'{"npm":"npm"}\' result.purl && exit 9; exit 7', code=7)

    def test_source_without_a_usable_entry_is_an_error(self):
        self.write("package.json", VULNERABLE)
        self.assertIn("has no entry", self.scan("--source", self.feed("pkg:npm/lodash"), code=2))
        self.assertIn("1 line(s) name no version", self.scan("--source", self.feed("pkg:npm/lodash", LODASH)))

    def test_error_answer_is_not_a_clean_report(self):
        self.write("package.json", VULNERABLE)
        self.write("answer.json", '{"message":"Not Found"}')
        for kind in ("sarif", "sbom", "trivy"):
            with self.subTest(kind=kind):
                self.assertIn(f"is not a {kind} report", self.scan("--source", "answer.json", "--format", kind, code=2))


class DamagedLockfileTests(SafeCase):
    def incomplete(self, name, content, code=3):
        path = self.root / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        self.addCleanup(lambda: path.unlink(missing_ok=True))
        output = self.run_checker("--source", self.feed(LODASH, "pkg:npm/other@1.0.0"), "--export-json", "out.json",
                                  "--strict", "--no-runtime-check", code=code)
        report = self.report()
        path.unlink()
        self.assertEqual(report["incomplete"], code == 3, output)
        return {row["file"].removeprefix("./") for row in report["vulnerabilities"]}

    def test_entries_without_a_version_fall_back_to_the_manifest(self):
        self.write("package.json", VULNERABLE)
        cases = {
            "yarn.lock": "# yarn lockfile v1\n\nlodash@4.17.20:\n  resolved \"https://x.invalid/lodash.tgz\"\n",
            "package-lock.json": '{"version":"1.0.0","lockfileVersion":3,"packages":{"":{"version":"1.0.0"},"node_modules/lodash":{}}}',
            "npm-shrinkwrap.json": '{"lockfileVersion":1,"dependencies":{"lodash":{"resolved":"x"}}}',
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n\n  lodash:\n    resolution: {integrity: sha512-x}\n",
            "bun.lock": '{\n  "lockfileVersion": 1,\n  "packages": {\n    "lodash": ["lodash", "", {}, "sha512-x"],\n  }\n}\n',
            "deno.lock": '{"version":"4","npm":{"lodash":{"integrity":"sha512-x"}}}',
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.incomplete(name, content), {"package.json"})
        yarn6 = {"__metadata": {"version": 13}, "entries": {"lodash@npm:4.17.20": {"resolution": {"resolution": "lodash@npm:4.17.20"}}}}
        self.assertEqual(self.incomplete("yarn.lock", json.dumps(yarn6)), {"package.json"})

    def test_readable_entries_of_a_damaged_yarn_lock_are_still_checked(self):
        lock = "# yarn lockfile v1\n\nlodash@4.17.20:\n\nother@^1.0.0:\n  version \"1.0.0\"\n"
        self.assertEqual(self.incomplete("yarn.lock", lock), {"yarn.lock"})

    def test_one_npm_entry_without_its_version_is_not_hidden_by_the_others(self):
        ok = {"version": "1.0.0", "resolved": "https://registry.npmjs.org/ok/-/ok-1.0.0.tgz"}
        self.write("package.json", json.dumps({"dependencies": {"ok": "1.0.0", "lodash": "4.17.20"}}))
        for entry, code in {"https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz": 1, "": 1,
                            "git+ssh://git@github.com/lodash/lodash.git#abc": 0, "file:../lodash": 0}.items():
            with self.subTest(resolved=entry):
                damaged = {"resolved": entry} if entry else {"optional": True}
                self.write("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {
                    "": {}, "node_modules/lodash": damaged, "node_modules/ok": ok}}))
                self.scan("--source", self.feed(LODASH), "--export-json", "out.json", code=code)
                self.assertEqual(self.report()["incomplete"], code == 1)

    def test_a_lockfile_without_a_package_does_not_hide_the_manifest(self):
        cases = {
            "yarn.lock": ["# yarn lockfile v1\n", "__metadata:\n  version: 8\n", '{"__metadata":{"version":13},"entries":{}}'],
            "package-lock.json": ['{"lockfileVersion":3,"packages":{}}'],
            "pnpm-lock.yaml": ["lockfileVersion: '9.0'\n"],
        }
        for name, contents in cases.items():
            for content in contents:
                with self.subTest(name=name, content=content):
                    self.write("package.json", VULNERABLE)
                    self.assertEqual(self.incomplete(name, content, code=1), {"package.json"})
                    # A project that has no dependency, or only members of its own, stays clean.
                    for manifest in ("{}", '{"dependencies":{"lodash":"workspace:*"}}'):
                        self.write("package.json", manifest)
                        self.assertEqual(self.incomplete(name, content, code=0), set())

    def test_lockfiles_without_dependency_or_with_local_ones_are_complete(self):
        self.write("package.json", "{}")
        cases = {
            "yarn.lock": "# yarn lockfile v1\n\n",
            "package-lock.json": '{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"resolved":"a","link":true},"a":{}}}',
            "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\npackages:\n\n  a@file:a:\n    resolution: {directory: a, type: directory}\n",
            "bun.lock": '{\n  "lockfileVersion": 1,\n  "packages": {\n    "a": ["a@workspace:a"],\n  }\n}\n',
            "deno.lock": '{"version":"2","npm":{"specifiers":{},"packages":{}}}',
            "Cargo.lock": 'version = 4\n\n[[package]]\nname = "me"\nversion = "0.1.0"\n',
            "uv.lock": 'version = 1\n\n[[package]]\nname = "me"\nsource = { editable = "." }\n',
            "Package.resolved": '{"pins":[{"location":"https://x.invalid/a","state":{"branch":"main","revision":"abc"}}],"version":2}',
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.incomplete(name, content, code=0), set())

    def test_other_ecosystems_do_not_pass_either(self):
        cases = {
            "Cargo.lock": '[[package]]\nname = "a"\nsource = "registry+https://x.invalid"\n',
            "poetry.lock": '[[package]]\nname = "a"\nfiles = [{file = "a.whl", hash = "sha256:x"}]\n',
            "Pipfile.lock": '{"_meta":{},"default":{"a":{"hashes":["sha256:x"]}}}',
            "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    a\n",
            "composer.lock": '{"packages":[{"name":"a/a","dist":{"type":"zip"}}]}',
            "gradle.lockfile": "# header\ncom.a:a=runtimeClasspath\nempty=\n",
            "packages.config": '<packages>\n  <package id="a" />\n</packages>\n',
            "packages.lock.json": '{"version":1,"dependencies":{"net8.0":{"a":{"type":"Direct"}}}}',
            "app.deps.json": '{"libraries":{"a":{"type":"package"}}}',
            "pubspec.lock": "packages:\n  a:\n    dependency: main\n    source: hosted\nsdks:\n  dart: x\n",
            "mix.lock": '%{\n  "a": {:hex, :a},\n}\n',
            "go.sum": "example.com/a h1:abc=\n",
        }
        for name, content in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.incomplete(name, content), set())

    def test_error_answers_are_not_project_files(self):
        answers = ['{"message":"Not Found"}', "404: Not Found\n", "<!DOCTYPE html>\n<p>x</p>\n",
                   "version https://git-lfs.github.com/spec/v1\noid sha256:x\n", "lodash==4.17.20\n".encode("utf-16")]
        for answer in answers:
            with self.subTest(answer=answer):
                self.assertEqual(self.incomplete("requirements.txt", answer), set())
        self.assertEqual(self.incomplete("app.deps.json", answers[0]), set())
        self.write("bom.json", answers[0])
        self.assertIn("Not a readable CycloneDX or SPDX SBOM",
                      self.scan("--sbom", "bom.json", "--source", self.feed(LODASH), code=3))

    def test_byte_order_mark_changes_nothing(self):
        yarn6 = {"__metadata": {"version": 13}, "entries": {
            "lodash@npm:4.17.20": {"resolution": {"resolution": "lodash@npm:4.17.20", "version": "4.17.20"}}}}
        cases = {
            "yarn.lock": json.dumps(yarn6),
            "sub/yarn.lock": 'lodash@4.17.20:\n  version "4.17.20"\n',
            "package-lock.json": '{"lockfileVersion":3,"packages":{"node_modules/lodash":{"version":"4.17.20"}}}',
            "pnpm-lock.yaml": "packages:\n\n  lodash@4.17.20:\n    resolution: {}\n",
            "deno.lock": '{"version":"4","npm":{"lodash@4.17.20":{}}}',
            "package.json": VULNERABLE,
            "requirements.txt": "lodash==4.17.20\n",
            "Cargo.lock": '[[package]]\nname = "lodash"\nversion = "4.17.20"\n',
            "Pipfile.lock": '{"default":{"lodash":{"version":"==4.17.20"}}}',
            "Gemfile.lock": "GEM\n  specs:\n    lodash (4.17.20)\n",
            "composer.lock": '{"packages":[{"name":"lodash","version":"4.17.20"}]}',
            "gradle.lockfile": "org:lodash:4.17.20=runtimeClasspath\n",
            "packages.config": '<packages><package id="lodash" version="4.17.20" /></packages>\n',
            "packages.lock.json": '{"dependencies":{"net8.0":{"lodash":{"type":"Direct","resolved":"4.17.20"}}}}',
            "app.deps.json": '{"libraries":{"lodash/4.17.20":{"type":"package"}}}',
            "pubspec.lock": 'packages:\n  lodash:\n    source: hosted\n    version: "4.17.20"\n',
            "mix.lock": '%{\n  "lodash": {:hex, :lodash, "4.17.20"},\n}\n',
            "go.mod": "require lodash v4.17.20\n",
            "go.sum": "lodash v4.17.20 h1:x=\n",
            "Package.resolved": '{"pins":[{"location":"https://lodash","state":{"version":"4.17.20"}}]}',
        }
        types = ("npm", "pypi", "cargo", "gem", "composer", "nuget", "pub", "hex", "swift", "golang")
        purls = [f"pkg:{t}/lodash@4.17.20" for t in types] + ["pkg:maven/org/lodash@4.17.20"]
        for name, content in cases.items():
            for mark in (b"", BOM):
                with self.subTest(name=name, mark=mark):
                    found = self.findings(name, mark + content.encode(), *purls)
                    self.assertEqual(found, {"org:lodash@4.17.20" if name == "gradle.lockfile" else "lodash@4.17.20"})
            (self.root / name).unlink()

    def test_go_sum_without_a_module_does_not_hide_go_mod(self):
        purl = "pkg:golang/example.com/mod@1.2.3"
        self.write("go.mod", "module me\n\nrequire example.com/mod v1.2.3\n")
        for content, code in (("", 1), ("example.com/mod v1.2.3/go.mod h1:x=\n", 1), ('{"message":"Not Found"}', 1)):
            with self.subTest(content=content):
                self.write("go.sum", content)
                self.assertIn("[./go.mod] example.com/mod@1.2.3", self.scan("--source", self.feed(purl), code=code))
        self.write("go.sum", "example.com/mod v1.2.4 h1:x=\n")
        self.scan("--source", self.feed(purl), code=0)

    def test_blank_bun_lock_does_not_hide_bun_lockb(self):
        self.write("bun.lock", "")
        self.write("bun.lockb", "binary")
        self.assertIn("bun.lockb is binary", self.run_checker("--source", self.feed(LODASH), code=3, PATH=self.path_without_bun()))

    def path_without_bun(self):
        folder = self.root / "no-bun"
        folder.mkdir()
        for directory in reversed(os.environ["PATH"].split(os.pathsep)):
            if not os.path.isdir(directory):
                continue
            for tool in os.listdir(directory):
                source = os.path.join(directory, tool)
                if tool != "bun" and os.path.isfile(source) and os.stat(source).st_mode & stat.S_IXUSR:
                    link = folder / tool
                    link.unlink(missing_ok=True)
                    link.symlink_to(source)
        return str(folder)


class SourceRangeTests(SafeCase):
    def source(self, *ranges, name="lodash"):
        return self.write("source.json", json.dumps({name: {"versions_range": list(ranges)}}))

    def test_unreadable_source_range_makes_the_scan_incomplete(self):
        self.write("package.json", VULNERABLE)
        for text in ("banana", "<4.18.0 or >5", "4.0.0 to 5.0.0", ">=x.y", "[4.0.0,", "<4.0.0 || oops"):
            with self.subTest(range=text):
                output = self.scan("--source", self.source(text), "--export-json", "out.json", code=3)
                self.assertNotIn("No vulnerable packages", output)
                report = self.report()
                self.assertTrue(report["incomplete"])
                self.assertIn(text, " ".join(report["incomplete_reasons"]))
                self.assertIn("lodash", " ".join(report["incomplete_reasons"]))

    def test_unreadable_source_range_leaves_the_rest_alone(self):
        self.write("package.json", VULNERABLE)
        self.scan("--source", self.source("banana", "<4.18.0"), code=1)
        self.scan("--source", self.source("banana", "<4.18.0"), "--strict", code=3)
        # Not a package of this project: nothing was left unchecked.
        self.scan("--source", self.source("banana", name="other"), code=0)
        for text in ("<4.0.0", ">=5 <6 || ^3", "!=4.17.20", "[1.0,2.0)", "3.x"):
            with self.subTest(range=text):
                self.scan("--source", self.source(text), code=0)

    def test_branch_name_among_the_versions_of_an_advisory(self):
        self.write("requirements.txt", "radicale==3.1.0\n")
        self.scan("--source", self.feed("pkg:pypi/radicale@archive/1.0.x"), code=0)


class PackageRangeTests(SafeCase):
    def lookup(self, version, *purls, code, name="lodash", ecosystem="npm"):
        output = self.scan("--package-name", name, "--package-version", version, "--ecosystem", ecosystem,
                           "--source", self.feed(*purls), "--export-json", "out.json", code=code)
        return output, self.report()

    def test_range_is_checked_against_the_feeds(self):
        exact = LODASH
        ranged = "pkg:npm/lodash@>=4.0.0 <4.17.21?ghsa=GHSA-range"
        cases = [
            ("^4.17.0", exact, 1), ("^4.17.0", ranged, 1), ("~4.17.20", ranged, 1), ("4.x", ranged, 1), ("*", ranged, 1),
            (">=1.0.0 <2.0.0 || >=4.17.0", ranged, 1), ("<4.0.1", ranged, 1), (">4.17.19", ranged, 1), ("3.0.0 - 4.0.0", ranged, 1),
            ("<4.0.0", ranged, 0), ("^4.17.21", exact, 0), ("^4.17.21", ranged, 0), (">4.17.20", ranged, 0), ("^3.0.0 || ^5.0.0", ranged, 0),
        ]
        for version, purl, code in cases:
            with self.subTest(version=version, purl=purl):
                output, report = self.lookup(version, purl, code=code)
                self.assertEqual(report["coverage"]["package_checks"], 1)
                self.assertEqual([row["package"] for row in report["vulnerabilities"]], ["lodash@" + version] * code)
        self.assertEqual(self.lookup("^4.17.0", exact, ranged, code=1)[1]["vulnerabilities"][0]["advisories"][1]["ghsa"], "GHSA-range")

    def test_range_above_a_prerelease_reaches_the_next_one(self):
        purl = "pkg:npm/lodash@>=1.0.0-beta.1 <1.0.0-rc.5"
        self.lookup(">1.0.0-rc.1", purl, code=1)
        self.lookup(">1.0.0-rc.1 <1.0.0", purl, code=1)
        self.lookup(">1.0.0-rc.5", purl, code=0)

    def test_other_ecosystems_use_their_own_ranges(self):
        self.lookup("[1.0,2.0)", "pkg:maven/org/demo@>=1.5 <1.6", name="org:demo", ecosystem="maven", code=1)
        self.lookup("[1.0,1.5)", "pkg:maven/org/demo@>=1.5 <1.6", name="org:demo", ecosystem="maven", code=0)
        self.lookup("~=1.4", "pkg:pypi/demo@>=1.9 <2.0", name="demo", ecosystem="pypi", code=1)
        self.lookup("~=1.4.0", "pkg:pypi/demo@>=1.9 <2.0", name="demo", ecosystem="pypi", code=0)

    def test_unreadable_range_is_refused(self):
        for version in ("^latest", ">=1.0.0 && <2.0.0", ">=", ">=oops <2.0.0", "[1.0,oops)"):
            with self.subTest(version=version):
                output = self.scan("--package-name", "lodash", "--package-version", version, "--source", self.feed(LODASH), code=2)
                self.assertIn("is not a version range", output)

    def test_version_without_a_number_is_refused(self):
        for version in ("latest", "banana", "x", " ", "||"):
            with self.subTest(version=version):
                output = self.scan("--package-name", "lodash", "--package-version", version,
                                   "--source", self.feed("pkg:npm/lodash@<4.17.21"), code=2)
                self.assertIn("--package-version '" + version + "' is not a version", output)
        # A source may name such a version: then it is found.
        self.lookup("dev-master", "pkg:composer/vendor/demo@dev-master", name="vendor/demo", ecosystem="composer", code=1)
