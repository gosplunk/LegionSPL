from dataclasses import dataclass,asdict
from ..models import GateError,Pool
from ..canonical import digest

VERSION='environment-composition/1.7'
ROLES=('auth','access','process','network','cloud','dns')
@dataclass(frozen=True)
class EnvironmentSpec:
    seed: int
    anchor: int
    mode: str='hybrid'
    layout: str='nested'
    use_class: str='DEVELOPMENT'
    activity_count: int=16
    def validate(self):
        if type(self.seed)is not int or not 0<=self.seed<2**63:raise GateError('Invalid environment seed')
        if type(self.anchor)is not int:raise GateError('Explicit integer environment anchor required')
        if self.mode not in ('hybrid','fictional'):raise GateError('Unsupported environment mode')
        if self.layout not in ('nested','pipe','kv'):raise GateError('Unsupported environment layout')
        if self.use_class not in [p.value for p in Pool]:raise GateError('Unknown use class')
        if self.use_class!='DEVELOPMENT':raise GateError('Native composition v1 is development-only; private pools are not populated')
        if not 16<=self.activity_count<=64:raise GateError('Environment activity quota 16..64')
    def to_dict(self):self.validate();return asdict(self)
    @property
    def environment_id(self):return 'env1_'+digest({'version':VERSION,**self.to_dict()})[:24]

@dataclass(frozen=True)
class Task:
    name: str
    left: str
    right: str
    window: int
    description: str
    output: dict
    def to_dict(self):return asdict(self)

TASKS={
 'auth_then_access':Task('auth_then_access','auth','access',60,'Distinct principals with successful authentication preceding successful service access on the same endpoint within [0,60) seconds.',{'entity':'string','value':'integer'}),
 'access_without_auth':Task('access_without_auth','auth','access',60,'Distinct service observations lacking a successful same-principal same-endpoint authentication in the preceding [0,60) seconds.',{'entity':'string','value':'integer'}),
 'process_network':Task('process_network','process','network',3,'Distinct network observations with a same-endpoint same-process-ID execution in the preceding [0,3) seconds.',{'entity':'string','value':'integer'}),
 'identity_cloud':Task('identity_cloud','auth','cloud',60,'Distinct cloud changes attributable to successful same-principal same-endpoint authentication within [0,60) seconds.',{'entity':'string','value':'integer'}),
 'auth_dns':Task('auth_dns','auth','dns',20,'Distinct DNS observations preceded by successful same-principal same-endpoint authentication within [0,20) seconds.',{'entity':'string','value':'integer'}),
 'process_service':Task('process_service','process','access',6,'Distinct service observations preceded by same-principal same-endpoint process execution within [0,6) seconds.',{'entity':'string','value':'integer'}),
}
