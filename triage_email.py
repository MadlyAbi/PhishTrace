"""Offline email triage. No network calls, attachment extraction or verdicts."""
import argparse
import hashlib
import json
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 5 * 1024 * 1024
URL = re.compile(r'https?://[^\s<>"\x27]+', re.I)


def domain(address):
    return address.rsplit("@", 1)[-1].lower().rstrip(".") if "@" in address else ""


def domains(message, header):
    return sorted({d for _, a in getaddresses(
        [str(x) for x in message.get_all(header, [])])
        if (d := domain(a))})


def defang(host):
    return host.replace(".", "[.]")


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.urls = []

    def handle_starttag(self, tag, attrs):
        self.urls.extend(v for k, v in attrs if k in {"href", "src", "action"}
                         and v and v.lower().startswith(("http://", "https://")))


def analyze(raw):
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Input must contain 1 to 5 MiB of email data or less")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if not message.keys():
        raise ValueError("No email headers found")
    sender = domains(message, "From")
    reply = domains(message, "Reply-To")
    envelope = domains(message, "Return-Path")
    reported_auth = [str(x) for x in message.get_all("Authentication-Results", [])]
    findings = []
    if sender and reply and set(sender).isdisjoint(reply):
        findings.append("From and Reply-To domains differ; validate business context.")
    if not reported_auth:
        findings.append("No Authentication-Results header found; authentication unknown.")
    attachments = []
    link_hosts = set()
    for part in message.walk():
        if part.is_multipart():
            continue
        if part.get_content_disposition() == "attachment" or part.get_filename():
            data = part.get_payload(decode=True) or b""
            attachments.append({"content_type": part.get_content_type(),
                                "bytes": len(data),
                                "sha256": hashlib.sha256(data).hexdigest()})
            continue
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        data = part.get_payload(decode=True) or b""
        try:
            body = data.decode(part.get_content_charset() or "utf-8", errors="replace")
        except LookupError:
            body = data.decode("utf-8", errors="replace")
        urls = URL.findall(body)
        if part.get_content_type() == "text/html":
            links = Links()
            links.feed(body)
            urls.extend(links.urls)
        for url in urls:
            try:
                host = urlsplit(url).hostname
            except ValueError:
                continue
            if host:
                link_hosts.add(defang(host.lower().rstrip(".")))
    if attachments:
        findings.append("Attachment metadata collected; content not executed or validated.")
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "from_domains": [defang(d) for d in sender],
        "reply_to_domains": [defang(d) for d in reply],
        "return_path_domains": [defang(d) for d in envelope],
        "authentication_header_count": len(reported_auth),
        "reported_authentication": [
            sorted(set(re.findall(r"\b(?:spf|dkim|dmarc|compauth)\s*=\s*[a-z]+", h.lower())))
            for h in reported_auth],
        "authentication_note": "Unverified header claims; trust only an approved receiving gateway.",
        "url_hosts_defanged": sorted(link_hosts),
        "attachments": attachments,
        "review_notes": findings,
        "verdict": "not_assessed"
    }


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("email", type=Path, help="Raw RFC 5322 email (.eml or text)")
    args = cli.parse_args()
    try:
        with args.email.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
        result = analyze(data)
    except (OSError, ValueError, RecursionError) as exc:
        cli.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
