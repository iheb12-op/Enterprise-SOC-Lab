#!/usr/bin/env python3
# Cree les index patterns, visualisations et dashboards du SOC lab
# dans OpenSearch Dashboards (API saved_objects).
import base64
import json
import os
import sys
import urllib.error
import urllib.request

BASE = "http://127.0.0.1:5601"
PW = os.environ.get("OS_PW", "")
TENANT = os.environ.get("TENANT")
DRY = os.environ.get("DRY") == "1"
IDX = {
    "zeek": ("soc-zeek", "soc-zeek-*"),
    "suricata": ("soc-suricata", "soc-suricata-*"),
    "fortigate": ("soc-fortigate", "soc-fortigate-*"),
}
ERR = []


def api(kind, oid, attrs, refs=None):
    body = {"attributes": attrs}
    if refs:
        body["references"] = refs
    if DRY:
        json.dumps(body)
        print("DRY", kind, oid)
        return True
    url = "%s/api/saved_objects/%s/%s?overwrite=true" % (BASE, kind, oid)
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    req.add_header("osd-xsrf", "true")
    tok = base64.b64encode(("admin:" + PW).encode()).decode()
    req.add_header("Authorization", "Basic " + tok)
    if TENANT:
        req.add_header("securitytenant", TENANT)
    try:
        urllib.request.urlopen(req, timeout=30).read()
        print("OK  ", kind, oid)
        return True
    except urllib.error.HTTPError as e:
        print("ERREUR", kind, oid, e.code, e.read()[:300])
    except Exception as e:
        print("ERREUR", kind, oid, e)
    ERR.append(oid)
    return False


def terms(i, field, size, schema):
    return {"id": str(i), "enabled": True, "type": "terms", "schema": schema,
            "params": {"field": field, "orderBy": "1", "order": "desc",
                       "size": size, "otherBucket": False,
                       "otherBucketLabel": "Other", "missingBucket": False,
                       "missingBucketLabel": "Missing"}}


COUNT = {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}}
HISTO = {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment",
         "params": {"field": "@timestamp", "useNormalizedOpenSearchInterval": True,
                    "scaleMetricValues": False, "interval": "auto",
                    "drop_partials": False, "min_doc_count": 1, "extended_bounds": {}}}


def vis_state(title, kind, fields):
    if kind == "metric":
        return {"title": title, "type": "metric", "aggs": [COUNT], "params": {
            "addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {"percentageMode": False, "useRanges": False,
                       "colorSchema": "Green to Red", "metricColorMode": "None",
                       "colorsRange": [{"from": 0, "to": 10000}],
                       "labels": {"show": True}, "invertColors": False,
                       "style": {"bgFill": "#000", "bgColor": False,
                                 "labelColor": False, "subText": "", "fontSize": 60}}}}
    if kind == "pie":
        return {"title": title, "type": "pie",
                "aggs": [COUNT, terms(2, fields[0], 10, "segment")],
                "params": {"type": "pie", "addTooltip": True, "addLegend": True,
                           "legendPosition": "right", "isDonut": True,
                           "labels": {"show": False, "values": True,
                                      "last_level": True, "truncate": 100}}}
    if kind == "table":
        aggs = [COUNT]
        for n, f in enumerate(fields):
            aggs.append(terms(2 + n, f, 10, "bucket"))
        return {"title": title, "type": "table", "aggs": aggs,
                "params": {"perPage": 10, "showPartialRows": False,
                           "showMetricsAtAllLevels": False,
                           "sort": {"columnIndex": None, "direction": None},
                           "showTotal": False, "totalFunc": "sum", "percentageCol": ""}}
    return {"title": title, "type": "histogram", "aggs": [COUNT, HISTO], "params": {
        "type": "histogram", "grid": {"categoryLines": False},
        "categoryAxes": [{"id": "CategoryAxis-1", "type": "category",
                          "position": "bottom", "show": True, "style": {},
                          "scale": {"type": "linear"},
                          "labels": {"show": True, "filter": True, "truncate": 100},
                          "title": {}}],
        "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value",
                       "position": "left", "show": True, "style": {},
                       "scale": {"type": "linear", "mode": "normal"},
                       "labels": {"show": True, "rotate": 0, "filter": False,
                                  "truncate": 100},
                       "title": {"text": "Count"}}],
        "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked",
                          "data": {"label": "Count", "id": "1"},
                          "valueAxis": "ValueAxis-1",
                          "drawLinesBetweenPoints": True, "lineWidth": 2,
                          "showCircles": True}],
        "addTooltip": True, "addLegend": False, "legendPosition": "right",
        "times": [], "addTimeMarker": False, "labels": {"show": False},
        "thresholdLine": {"show": False, "value": 10, "width": 1,
                          "style": "full", "color": "#E7664C"}}}


def make_vis(vid, title, src, kind, query="", fields=None):
    ipid = IDX[src][0]
    attrs = {"title": title, "visState": json.dumps(vis_state(title, kind, fields or [])),
             "uiStateJSON": "{}", "description": "", "version": 1,
             "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({
                 "query": {"query": query, "language": "kuery"}, "filter": [],
                 "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})}}
    refs = [{"name": "kibanaSavedObjectMeta.searchSourceJSON.index",
             "type": "index-pattern", "id": ipid}]
    api("visualization", vid, attrs, refs)
    return vid


def make_dash(did, title, vids):
    panels, refs = [], []
    for n, v in enumerate(vids):
        panels.append({"version": "2.13.0",
                       "gridData": {"x": (n % 2) * 24, "y": (n // 2) * 15,
                                    "w": 24, "h": 15, "i": str(n)},
                       "panelIndex": str(n), "embeddableConfig": {},
                       "panelRefName": "panel_%d" % n})
        refs.append({"name": "panel_%d" % n, "type": "visualization", "id": v})
    attrs = {"title": title, "description": "", "version": 1,
             "panelsJSON": json.dumps(panels),
             "optionsJSON": json.dumps({"hidePanelTitles": False, "useMargins": True}),
             "timeRestore": True, "timeFrom": "now-7d", "timeTo": "now",
             "refreshInterval": {"pause": True, "value": 0},
             "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                 {"query": {"query": "", "language": "kuery"}, "filter": []})}}
    api("dashboard", did, attrs, refs)


def main():
    if not PW and not DRY:
        sys.exit("Variable OS_PW absente")
    for src, (iid, title) in IDX.items():
        api("index-pattern", iid, {"title": title, "timeFieldName": "@timestamp"})

    v = make_vis
    make_dash("soc-d1-overview", "SOC | 1 Vue d'ensemble", [
        v("soc-v-ov-conn", "Connexions Zeek", "zeek", "metric", "zeek_log:conn"),
        v("soc-v-ov-alerts", "Alertes Suricata", "suricata", "metric", "event_type:alert"),
        v("soc-v-ov-deny", "Refus FortiGate", "fortigate", "metric", "action:deny"),
        v("soc-v-ov-allow", "Trafic autorise FortiGate", "fortigate", "metric", "action:accept"),
        v("soc-v-ov-tz", "Connexions Zeek dans le temps", "zeek", "histogram", "zeek_log:conn"),
        v("soc-v-ov-tf", "Logs FortiGate dans le temps", "fortigate", "histogram", "")])
    make_dash("soc-d2-firewall", "SOC | 2 Pare-feu FortiGate", [
        v("soc-v-fw-action", "Actions (trafic)", "fortigate", "pie", "type:traffic", ["action.keyword"]),
        v("soc-v-fw-pol", "Regles utilisees (policyid)", "fortigate", "pie", "type:traffic", ["policyid.keyword"]),
        v("soc-v-fw-deny", "Refus : source > destination", "fortigate", "table", "action:deny", ["srcip.keyword", "dstip.keyword"]),
        v("soc-v-fw-svc", "Services", "fortigate", "table", "type:traffic", ["service.keyword"]),
        v("soc-v-fw-time", "Refus dans le temps", "fortigate", "histogram", "action:deny")])
    make_dash("soc-d3-suricata", "SOC | 3 Alertes Suricata", [
        v("soc-v-ids-sig", "Signatures", "suricata", "pie", "event_type:alert", ["alert.signature.keyword"]),
        v("soc-v-ids-cat", "Categories", "suricata", "pie", "event_type:alert", ["alert.category.keyword"]),
        v("soc-v-ids-pairs", "Source > destination", "suricata", "table", "event_type:alert", ["src_ip.keyword", "dest_ip.keyword"]),
        v("soc-v-ids-time", "Alertes dans le temps", "suricata", "histogram", "event_type:alert")])
    make_dash("soc-d4-zeek", "SOC | 4 Reseau Zeek", [
        v("soc-v-zk-state", "Etats de connexion", "zeek", "pie", "zeek_log:conn", ["conn_state.keyword"]),
        v("soc-v-zk-proto", "Protocoles", "zeek", "pie", "zeek_log:conn", ["proto.keyword"]),
        v("soc-v-zk-pairs", "Source > destination", "zeek", "table", "zeek_log:conn", ["id.orig_h.keyword", "id.resp_h.keyword"]),
        v("soc-v-zk-ports", "Ports de destination", "zeek", "table", "zeek_log:conn", ["id.resp_p"]),
        v("soc-v-zk-time", "Connexions dans le temps", "zeek", "histogram", "zeek_log:conn")])
    make_dash("soc-d5-dns", "SOC | 5 DNS", [
        v("soc-v-dns-q", "Noms interroges", "zeek", "table", "zeek_log:dns", ["query.keyword"]),
        v("soc-v-dns-rc", "Codes de reponse", "zeek", "pie", "zeek_log:dns", ["rcode_name.keyword"]),
        v("soc-v-dns-cli", "Clients DNS", "zeek", "table", "zeek_log:dns", ["id.orig_h.keyword"]),
        v("soc-v-dns-time", "Requetes DNS dans le temps", "zeek", "histogram", "zeek_log:dns")])
    make_dash("soc-d6-http", "SOC | 6 HTTP", [
        v("soc-v-http-ua", "User-Agent", "zeek", "table", "zeek_log:http", ["user_agent.keyword"]),
        v("soc-v-http-uri", "URI demandees", "zeek", "table", "zeek_log:http", ["uri.keyword"]),
        v("soc-v-http-meth", "Methodes", "zeek", "pie", "zeek_log:http", ["method.keyword"]),
        v("soc-v-http-st", "Codes de statut", "zeek", "pie", "zeek_log:http", ["status_code"]),
        v("soc-v-http-time", "Requetes HTTP dans le temps", "zeek", "histogram", "zeek_log:http")])
    print("TERMINE, erreurs:", ERR if ERR else "aucune")


main()
