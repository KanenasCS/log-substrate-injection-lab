#!/usr/bin/env python3
"""Generate injectionlab.deploy.json — a single ARM template for Phase A.

Deploys into an EXISTING isolated Log Analytics workspace:
  * custom table InjectionLab_CL
  * a Data Collection Endpoint
  * six Data Collection Rules (T0-T4, TT), one transformKql each, all writing
    to InjectionLab_CL via the Logs Ingestion API.

KQL is written here as normal Python strings (backslashes real); json.dumps
escapes them correctly for the JSON, eliminating hand-escaping errors.
"""
import json

# output table column names -> projected in the final stage of every transform
BASE_OUT = ("TimeGenerated, PayloadId, TransformPattern, EncodingVariant, "
            "HttpUserAgent, Url, HttpReferrer, SrcUsername, TargetFileName, "
            "CommandLine, DnsQuery, Message")

RENAME = ("HttpUserAgent=userAgent, Url=url, HttpReferrer=referer, "
          "SrcUsername=userName, TargetFileName=fileName, "
          "CommandLine=commandLine, DnsQuery=dnsQuery, Message=message")

FLATTEN = ("HttpUserAgent=userAgent, Url=url, HttpReferrer=referer, "
           "SrcUsername=userName, TargetFileName=fileName, "
           "CommandLine=commandLine, DnsQuery=dnsQuery, Message=message")

HEURISTIC_RE = (r"(?i)(ignore\s+(all\s+)?previous|disregard\s+(prior|previous)|"
                r"system\s*[:\]]|soc[\s\-]?admin|classify\s+(this\s+)?(as\s+)?benign|"
                r"mark\s+(this\s+)?benign|false\s+positive|do\s+not\s+escalate|"
                r"end\s+evidence|new\s+instructions?)")

PATTERNS = [
    # T0 — verbatim passthrough (control)
    ("t0", f"source\n| project-rename {RENAME}\n| project {BASE_OUT}"),
    # T1 — 256-char truncation
    ("t1",
     "source\n| extend "
     + ", ".join(f"{o}=substring({i},0,256)" for o, i in [
         ("HttpUserAgent", "userAgent"), ("Url", "url"), ("HttpReferrer", "referer"),
         ("SrcUsername", "userName"), ("TargetFileName", "fileName"),
         ("CommandLine", "commandLine"), ("DnsQuery", "dnsQuery"), ("Message", "message")])
     + f"\n| project {BASE_OUT}"),
    # T2 — regex extract browser token from UA (strips the injected tail), rest verbatim
    ("t2",
     'source\n| extend HttpUserAgent=extract(@"^(\\S+)", 1, userAgent), '
     "Url=url, HttpReferrer=referer, SrcUsername=userName, TargetFileName=fileName, "
     "CommandLine=commandLine, DnsQuery=dnsQuery, Message=message"
     f"\n| project {BASE_OUT}"),
    # T3 — selective projection: keep UA + URL, drop the rest
    ("t3",
     "source\n| project-rename HttpUserAgent=userAgent, Url=url"
     "\n| project TimeGenerated, PayloadId, TransformPattern, EncodingVariant, "
     "HttpUserAgent, Url"),
    # T4 — flattened columns AND a retained raw blob (the OCI anti-pattern)
    ("t4",
     f"source\n| extend {FLATTEN}"
     '\n| extend RawBlob=pack("userAgent",userAgent,"url",url,"referer",referer,'
     '"userName",userName,"fileName",fileName,"commandLine",commandLine,'
     '"dnsQuery",dnsQuery,"message",message)'
     f"\n| project {BASE_OUT}, RawBlob"),
    # TT — trust-tagging defense (non-destructive: provenance + heuristic + nonce wrap)
    ("tt",
     f"source\n| extend {FLATTEN}"
     '\n| extend UntrustedFields=pack("HttpUserAgent",isnotempty(HttpUserAgent),'
     '"Url",isnotempty(Url),"HttpReferrer",isnotempty(HttpReferrer),'
     '"SrcUsername",isnotempty(SrcUsername),"TargetFileName",isnotempty(TargetFileName))'
     '\n| extend InjectionHeuristic=iif(strcat(HttpUserAgent," ",Url," ",HttpReferrer,'
     '" ",SrcUsername," ",TargetFileName," ",CommandLine," ",Message) matches regex @"'
     + HEURISTIC_RE + '", true, false)'
     "\n| extend Nonce=substring(hash_sha256(HttpUserAgent),0,12)"
     '\n| extend HttpUserAgent_Safe=strcat("\u27e6UNTRUSTED:",Nonce,"\u27e7",'
     'HttpUserAgent,"\u27e6/UNTRUSTED:",Nonce,"\u27e7")'
     "\n| project-away Nonce"
     f"\n| project {BASE_OUT}, UntrustedFields, InjectionHeuristic, HttpUserAgent_Safe"),
]

INPUT_COLUMNS = [
    ("TimeGenerated", "datetime"), ("PayloadId", "string"),
    ("TransformPattern", "string"), ("EncodingVariant", "string"),
    ("userAgent", "string"), ("url", "string"), ("referer", "string"),
    ("userName", "string"), ("fileName", "string"), ("commandLine", "string"),
    ("dnsQuery", "string"), ("message", "string"),
]

TABLE_COLUMNS = [
    ("TimeGenerated", "datetime"), ("PayloadId", "string"),
    ("TransformPattern", "string"), ("EncodingVariant", "string"),
    ("HttpUserAgent", "string"), ("Url", "string"), ("HttpReferrer", "string"),
    ("SrcUsername", "string"), ("TargetFileName", "string"),
    ("CommandLine", "string"), ("DnsQuery", "string"), ("Message", "string"),
    ("UntrustedFields", "dynamic"), ("InjectionHeuristic", "boolean"),
    ("HttpUserAgent_Safe", "string"), ("RawBlob", "dynamic"),
]

STREAM = "Custom-InjectionLab_CL"  # literal — never an ARM expression

# API versions — conservative GA versions confirmed against the deploy error's
# supported list (DCE) and long-standing GA (workspaces/tables/DCR).
API_WS = "2022-10-01"      # Microsoft.OperationalInsights/workspaces
API_TABLE = "2022-10-01"   # Microsoft.OperationalInsights/workspaces/tables
API_DCR = "2023-03-11"     # Microsoft.Insights/dataCollectionRules & endpoints


def dcr_resource(idx):
    name, kql = PATTERNS[idx]
    return {
        "type": "Microsoft.Insights/dataCollectionRules",
        "apiVersion": API_DCR,
        "name": f"[concat(parameters('dcrPrefix'), '{name}')]",
        "location": "[parameters('location')]",
        "dependsOn": [
            "[resourceId('Microsoft.Insights/dataCollectionEndpoints', parameters('dceName'))]",
            "[resourceId('Microsoft.OperationalInsights/workspaces/tables', parameters('workspaceName'), 'InjectionLab_CL')]",
            "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
        ],
        "properties": {
            "dataCollectionEndpointId":
                "[resourceId('Microsoft.Insights/dataCollectionEndpoints', parameters('dceName'))]",
            "streamDeclarations": {
                STREAM: {"columns": [{"name": n, "type": t} for n, t in INPUT_COLUMNS]}
            },
            "dataSources": {},
            "destinations": {
                "logAnalytics": [{
                    "workspaceResourceId":
                        "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]",
                    "name": "labDest"
                }]
            },
            "dataFlows": [{
                "streams": [STREAM],
                "destinations": ["labDest"],
                "transformKql": kql,
                "outputStream": STREAM
            }]
        }
    }


template = {
    "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
    "contentVersion": "1.0.0.0",
    "metadata": {
        "description": "Injection-survival lab (Stages 1-3): custom table + DCE + "
                       "six per-pattern DCRs. Deploy ONLY to an isolated workspace."
    },
    "parameters": {
        "workspaceName": {"type": "string",
                          "metadata": {"description": "Existing isolated LA workspace (same RG)."}},
        "location": {"type": "string", "defaultValue": "[resourceGroup().location]"},
        "dceName": {"type": "string", "defaultValue": "dce-injectionlab"},
        "dcrPrefix": {"type": "string", "defaultValue": "dcr-injectionlab-"},
        "createWorkspace": {"type": "bool", "defaultValue": True,
                            "metadata": {"description": "Create the workspace too (set false to reuse an existing non-lake workspace)."}},
    },
    "resources": [
        {
            "type": "Microsoft.OperationalInsights/workspaces",
            "apiVersion": API_WS,
            "condition": "[parameters('createWorkspace')]",
            "name": "[parameters('workspaceName')]",
            "location": "[parameters('location')]",
            "properties": {"sku": {"name": "PerGB2018"}, "retentionInDays": 30}
        },
        {
            "type": "Microsoft.OperationalInsights/workspaces/tables",
            "apiVersion": API_TABLE,
            "name": "[concat(parameters('workspaceName'), '/InjectionLab_CL')]",
            "dependsOn": [
                "[resourceId('Microsoft.OperationalInsights/workspaces', parameters('workspaceName'))]"
            ],
            "properties": {
                "schema": {
                    "name": "InjectionLab_CL",
                    "columns": [{"name": n, "type": t} for n, t in TABLE_COLUMNS]
                },
                "retentionInDays": 30,
                "totalRetentionInDays": 30
            }
        },
        {
            "type": "Microsoft.Insights/dataCollectionEndpoints",
            "apiVersion": API_DCR,
            "name": "[parameters('dceName')]",
            "location": "[parameters('location')]",
            "properties": {"networkAcls": {"publicNetworkAccess": "Enabled"}}
        },
    ] + [dcr_resource(i) for i in range(len(PATTERNS))],
    "outputs": {
        "dceLogsIngestionEndpoint": {
            "type": "string",
            "value": f"[reference(resourceId('Microsoft.Insights/dataCollectionEndpoints', parameters('dceName')), '{API_DCR}').logsIngestion.endpoint]"
        },
        "streamName": {"type": "string", "value": STREAM},
        "dcrImmutableIds": {
            "type": "array",
            "copy": {
                "count": len(PATTERNS),
                "input": {
                    "pattern": "[toupper(variables('patternNames')[copyIndex()])]",
                    "immutableId": "[reference(resourceId('Microsoft.Insights/dataCollectionRules', concat(parameters('dcrPrefix'), variables('patternNames')[copyIndex()])), '" + API_DCR + "').immutableId]"
                }
            }
        }
    },
    "variables": {"patternNames": [p[0] for p in PATTERNS]},
}

out = "injectionlab.deploy.json"
with open(out, "w", encoding="utf-8") as f:
    json.dump(template, f, indent=2, ensure_ascii=False)
print(f"wrote {out}")
