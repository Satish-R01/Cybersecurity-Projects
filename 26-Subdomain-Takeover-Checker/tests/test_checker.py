import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import takeover_checker as tc

SAMPLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "samples", "subdomains.jsonl")


def test_github_pages_unclaimed():
    f = tc.check_record({"name": "a.t", "cname": "x.github.io", "status": 404,
                         "body": "There isn't a GitHub Pages site here."})
    assert f["risk"] == "high" and f["service"] == "GitHub Pages"


def test_working_site_is_clean():
    assert tc.check_record({"name": "a.t", "cname": "x.github.io", "status": 200, "body": "hi"}) is None


def test_no_cname_is_ignored():
    assert tc.check_record({"name": "a.t", "cname": None}) is None


def test_azure_nxdomain_high():
    f = tc.check_record({"name": "a.t", "cname": "x.azurewebsites.net", "cname_resolves": False})
    assert f["risk"] == "high"


def test_unknown_nxdomain_medium():
    f = tc.check_record({"name": "a.t", "cname": "gone.vendor.test", "cname_resolves": False})
    assert f["risk"] == "medium" and f["service"] == "unknown"


def test_s3_bucket():
    f = tc.check_record({"name": "a.t", "cname": "b.s3.amazonaws.com", "status": 404,
                         "body": "<Code>NoSuchBucket</Code>"})
    assert f["service"] == "AWS S3" and f["risk"] == "high"


def test_empty_404_low():
    f = tc.check_record({"name": "a.t", "cname": "x.fastly.net", "status": 404, "body": ""})
    assert f["risk"] == "low"


def test_sample_file():
    recs = tc.load_records(SAMPLE)
    assert len(recs) == 10
    findings = tc.scan(recs)
    names = [f["name"] for f in findings]
    assert "blog.example-corp.test" in names
    assert "docs.example-corp.test" not in names
    assert findings[0]["risk"] == "high"
    assert len(findings) == 6
