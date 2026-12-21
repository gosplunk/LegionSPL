"""Shared entity graph and activity simulation, independent of log formats."""
import random,copy
from ..canonical import digest
from .models import ROLES

def graph(spec,user_count=12):
    rng=random.Random(spec.seed);prefix='e'+str(spec.seed%100000)
    users=[{'id':f'{prefix}.tenant{n}.alex','display_name':'alex' if n%2==0 else 'svc_inventory','account_type':'human' if n%2==0 else 'service','realm':'tenant'+str(n)} for n in range(user_count)]
    hosts=[{'id':f'{prefix}-node{n}','aliases':[f'{prefix}-node{n}.synthetic.invalid',f'NODE{n}'],'private_ip':'192.0.2.'+str(10+n),'public_ip':'198.51.100.9'} for n in range(3)]
    return {'schema_version':'legionlab.entity-graph/1','users':users,'hosts':hosts,'networks':[{'cidr':'192.0.2.0/24','nat_ip':'198.51.100.9'}],'cloud_account':'000000000000','resources':[{'id':'arn:aws:s3:::synthetic-'+prefix,'owner':users[0]['id']}],'applications':[{'id':'inventory-api','address':'203.0.113.20'}],'relationship_policy':'Strong identity + endpoint + bounded time; IP alone is deliberately ambiguous','rng_calibration':rng.randrange(2**32)}

def simulate(spec,entities):
    observations=[];activities=[]
    for i in range(spec.activity_count):
        user=entities['users'][i%len(entities['users'])]['id'];host=entities['hosts'][i%3]['id'];start=spec.anchor+i*90
        aid='activity-'+str(i);case=i%16
        activity={'id':aid,'principal':user,'endpoint':host,'started':start,'session_id':'session-'+str(i),'transaction_id':'reused-'+str(i%3),'case':case};activities.append(activity)
        def emit(role,offset,**changes):
            event={'role':role,'principal':user,'endpoint':host,'src':'198.51.100.9','process_id':4000+i%3,'session':'session-'+str(i),'transaction':'reused-'+str(i%3),'activity':aid,'event_id':role+'-'+str(i),'decision':'ok','time':start+offset,'amount':str([2,10,100,10][i%4]),'partition':'zone-a' if i%2 else 'zone-b','seq':i*10+ROLES.index(role),'item':'resource-'+str(i%7),'tags':['synthetic','tier-'+str(i%2)]+(['synthetic'] if i%9==0 else []),'schema_version':1+i%2}
            if i%4!=0:event['nullable']=None if i%4==1 else '' if i%4==2 else 'present'
            event.update(changes);observations.append(event)
        if case!=5:emit('auth',0,decision='fail' if case in (1,12) else 'ok')
        emit('access',-1 if case==2 else 61 if case==3 else 60 if case==11 else 10,endpoint=entities['hosts'][(i+1)%3]['id'] if case==4 else host,decision='fail' if case==13 else 'ok')
        emit('process',8)
        emit('network',11 if case==15 else 9,endpoint=entities['hosts'][(i+1)%3]['id'] if case==9 else host)
        emit('cloud',60 if case==11 else 12,principal=entities['users'][(i+1)%4]['id'] if case==10 else user)
        emit('dns',20 if case==14 else 14,endpoint=entities['hosts'][(i+1)%3]['id'] if case==4 else host)
        if case in (6,15):observations[-1].pop('session',None)
        if case==7:
            for event in list(observations[-6:]):
                duplicate=copy.deepcopy(event);duplicate['duplicate_of']=event['event_id'];observations.append(duplicate)
        if case==8:
            emit('access',11,principal=entities['users'][(i+1)%4]['id'],event_id='unrelated-access-'+str(i))
    random.Random(spec.seed^0x5A17).shuffle(observations)
    return activities,observations
