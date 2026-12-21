"""The controller CLI: python -m services.lab_orchestrator."""
import argparse
import getpass
import json
import sys
import uuid
from .controller import Controller
from .contracts import OPERATIONS, RELEASE


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db');parser.add_argument('--registry')
    sub=parser.add_subparsers(dest='command',required=True)
    sub.add_parser('training');sub.add_parser('status');sub.add_parser('preflight');sub.add_parser('operations')
    queue=sub.add_parser('queue');queue.add_argument('operation',choices=OPERATIONS)
    queue.add_argument('--arguments',default='{}',help='Exact operation JSON object; never a command')
    queue.add_argument('--request-id',required=True,help='Stable idempotency identity')
    for name in ('inspect','pause','cancel','resume'):
        p=sub.add_parser(name);p.add_argument('job_id')
    for kind in ('inference','checkpoint'):
        registration=sub.add_parser('register-'+kind);registration.add_argument('file')
    allocation=sub.add_parser('allocate-inference',help='Operator explicitly makes the named GPU available; no model is loaded by allocation')
    allocation.add_argument('--worker',required=True,choices=['jupiter']);allocation.add_argument('--model',required=True)
    allocation.add_argument('--available',action='store_true',required=True);allocation.add_argument('--minutes',type=int,default=30)
    args=parser.parse_args();controller=Controller(args.db,args.registry)
    actor=getpass.getuser()
    try:
        if args.command=='training':
            from .training import status
            result=status(controller)
        elif args.command=='status':result=controller.status()
        elif args.command=='operations':result={'operations':{k:list(v) for k,v in OPERATIONS.items()},'pinned_release':RELEASE}
        elif args.command=='preflight':result=controller.queue('inventory',{},actor,'preflight-'+uuid.uuid4().hex)
        elif args.command=='queue':result=controller.queue(args.operation,json.loads(args.arguments),actor,args.request_id)
        elif args.command=='inspect':result=controller.inspect(args.job_id)
        elif args.command in {'register-inference','register-checkpoint'}:
            from spl_qlora_model_lab.controller import Controller as ModelController
            body=json.loads(__import__('pathlib').Path(args.file).read_text())
            model_controller=ModelController(controller.ledger)
            result=(model_controller.register_inference(body) if args.command=='register-inference' else model_controller.register_checkpoint(body)).to_dict()
        elif args.command=='allocate-inference':
            from .models import authorize
            result=authorize(controller,args.worker,args.model,actor,args.minutes)
        else:result=controller.control(args.job_id,args.command,actor)
    except (ValueError,KeyError,OSError) as exc:
        print(json.dumps({'error':type(exc).__name__,'detail':'Operation rejected; inspect command arguments and component readiness'}));return 2
    print(json.dumps(result,indent=2));return 0


if __name__=='__main__':sys.exit(main())
