"""Run read-only native contract checks using the local Splunk MCP lab.

PYTHONPATH=.:scripts python scripts/tests/fixtures/windows_provider_native.py --output /tmp/windows-evidence.json
"""
import json
import subprocess
from pathlib import Path
from windows_event_binding import _census_args, _rows, _summarize, _spec, compile_query, validate

PAIR = {"index":"r4","sourcetype":"flex"}
WINDOW = ("1700000000","1700003600")
STANDARD = "Acme-Audit"
SYSMON = "Microsoft-Windows-Sysmon"
UNKNOWN = "Provider unavailable"
REQUESTS = {
  "both":{"kind":"rank","scope":"both","limit":3,"direction":"desc"},
  "sysmon":{"kind":"rank","scope":"sysmon","limit":3,"direction":"desc"},
  "standard":{"kind":"rank","scope":"standard","limit":3,"direction":"desc"},
  "volume":{"kind":"volume","scope":""},
  "id":{"kind":"id_count","scope":"both","event_id":1},
  "security":{"kind":"id_count","scope":"security","channel":"Security","event_id":1},
  "meaning":{"kind":"meaning","scope":"","event_id":1,"filters":{"host":"box"}},
  "application_and_sysmon":{"kind":"volume","scope":"both","include_with_sysmon":{"channel":"Application"}},
  "publisher_and_sysmon":{"kind":"volume","scope":"both","include_with_sysmon":{"provider":"Acme-Audit"}},
  "empty_host":{"kind":"volume","scope":"","filters":{"host":"other"}},
}
# A foreign event carries misleading extracted EventCode and Provider_Name in
# precisely the same source pair. Last event falls on the exclusive upper bound.
PREFIX = ('''| makeresults count=13 | streamstats count as n | eval index="r4",sourcetype="flex",host=if(n=11,"box2","box"),_time=1700000000+if(n=13,3600,n-1),'''
  '''p=case(n<=4,"Acme-Audit",n<=9,"Microsoft-Windows-Sysmon",n=11,"Other-Publisher"),'''
  '''c=case(n>=5 AND n<=9,"Microsoft-Windows-Sysmon/Operational",n=11,"Application",true(),"Security"),e=if(n>=8 AND n<=9,"3","1"),'''
  '''m=case(n<=4,"Policy refreshed",n<=9,"Process started",true(),"Device state"),Provider_Name="Wrong",EventCode=1 '''
  '''| eval _raw=if(n=12,"unrelated", "<Event xmlns=\\"http://schemas.microsoft.com/win/2004/08/events/event\\"><System>".if(isnull(p),"","<Provider Name=\\"".p."\\"/>")."<Channel>".c."</Channel><EventID>".e."</EventID></System><RenderingInfo><Message>".m."</Message></RenderingInfo></Event>") '''
  '''| where _time>=1700000000 AND _time<1700003600 | ''')

def dispatch(args, prefix=PREFIX):
    client = """import json,sys,requests,urllib3
from dotenv import dotenv_values
urllib3.disable_warnings()
cfg=dotenv_values('/app/config/ui.env')
r=requests.post(cfg['SPLUNK_MCP_URL'],verify=False,timeout=70,headers={'Authorization':'Bearer '+cfg['SPLUNK_LAB_BEARER_TOKEN']},json={'jsonrpc':'2.0','id':1,'method':'tools/call','params':{'name':'splunk_run_query','arguments':json.load(sys.stdin)}})
r.raise_for_status()
print(json.dumps(r.json()))
"""
    synthetic = {**args,"query":prefix + args["query"]}
    pipe = subprocess.run(["docker","exec","-i","agtsmith-ui-deploy","python","-c",client],input=json.dumps(synthetic),text=True,capture_output=True,check=True)
    response = json.loads(pipe.stdout)
    data = response.get("result",{}).get("structuredContent")
    if not data or data.get("truncated") is not False:
        raise ValueError((response,len(synthetic["query"])))
    return {"structured":data,"args":synthetic}

def oracle(name):
    # Enumerated independent expected population and observations.
    if name=="both": return [(STANDARD,"1",4),(SYSMON,"1",3),(SYSMON,"3",2)]
    if name=="sysmon": return [(SYSMON,"1",3),(SYSMON,"3",2)]
    if name=="standard": return [(STANDARD,"1",4),("Other-Publisher","1",1),(UNKNOWN,"1",1)]
    if name=="meaning": return [(STANDARD,"1","Policy refreshed",4),(SYSMON,"1","Process started",3),(UNKNOWN,"1","Device state",1)]
    return [{"volume":11,"id":9,"security":5,"application_and_sysmon":6,"publisher_and_sysmon":9,"empty_host":0}[name]]

# XML, nested native Winlogbeat JSON, and unrelated payloads share one pair.
# Bare provider/EventCode fields intentionally conflict with the raw records.
MIXED = ('''| makeresults count=9 | streamstats count as n | eval index="r4",sourcetype="flex",host="edge",EventCode=4,Provider_Name="Wrong",'''
         '''p=case(n=1 OR n=5,"Orchid",n<=4,"Microsoft-Windows-Sysmon"),c=if(n>=2 AND n<=4,"Microsoft-Windows-Sysmon/Operational","Application"),'''
         '''w=json_object("event_id",4,"provider_name",p,"channel",c,"computer_name","node"),'''
         '''_raw=case(n=1,"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4</EventID><Channel>Application</Channel><Provider Name='Orchid'/></System></Event>",'''
         '''n<=6,json_object("winlog",json(w),"message","raw JSON event"),n=7,json_object("Provider_Name","Wrong","EventCode",4),'''
         '''n=8,json_object("winlog",tostring(w)),true(),json_object("winlog.event_id",4,"winlog.channel","Application")) | ''')
MIXED_REQUEST = {"kind":"rank","scope":"both","direction":"desc","limit":3}


def run_mixed():
    native = dispatch(_census_args([PAIR],MIXED_REQUEST,WINDOW), MIXED)
    rows = _rows(native,[PAIR])
    proof = _summarize(rows,[],MIXED_REQUEST,WINDOW,{"status":"observed","interface":"search_visible_tstats_metadata"},[PAIR])
    assert proof["formats"] == ["winlog","xml"] and proof["missing_provider_count"] == 1
    assert proof["family_counts"] == {"standard":3, "sysmon":3}
    assert not proof["complete_within_observed_scope"]
    spec = _spec(MIXED_REQUEST,proof)
    query = compile_query(spec)
    validate(query,spec)
    answer = dispatch({"query":query,"earliest_time":WINDOW[0],"latest_time":WINDOW[1],"row_limit":10}, MIXED)
    actual = [(r["provider"],int(r["event_id"]),int(r["events"])) for r in answer["structured"]["results"]]
    expected = [(SYSMON,4,3),("Orchid",4,2),(UNKNOWN,4,1)]
    assert actual==expected
    return {"proof":proof,"census":native,"answer":answer,"actual":actual,"oracle":expected,"passed":True}


def run(output=None):
    runs={"mixed_winlog":run_mixed()}
    for name, req in REQUESTS.items():
        args = _census_args([PAIR],req,WINDOW)
        native = dispatch(args)
        rows = _rows(native,[PAIR])
        proof = _summarize(rows,[],req,WINDOW,{"status":"observed","interface":"search_visible_tstats_metadata"},[PAIR])
        spec = _spec(req,proof)
        answer = compile_query(spec)
        validate(answer,spec)
        result = dispatch({"query":answer,"earliest_time":WINDOW[0],"latest_time":WINDOW[1],"row_limit":20})
        data=result["structured"]["results"]
        actual=[tuple([r["provider"],r["event_id"],*([r.get("meaning")] if name=="meaning" else []),int(r["events"])]) if "provider" in r else int(r["events"]) for r in data]
        expected=oracle(name)
        if name=="meaning": actual.sort();expected.sort()
        runs[name]={"proof":proof,"native_census":native,"answer":result,"oracle":expected,"actual":actual,"passed":actual==expected}
        if output:
            output.write_text(json.dumps(runs,indent=2))
        print(name,actual==expected,actual,flush=True)
        assert actual==expected
if __name__=="__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path)
    run(parser.parse_args().output)
