"""Process-local control of a durable single-peer attempt.

Only the owning gateway may stop its live Popen. After process loss the
persistent leases/UNKNOWN intent remain the recovery authority. No PID kill.
"""
import threading
from ..v2.errors import require

class PeerControl:
    def __init__(self,actor,lab,run_id,config):
        self.actor,self.lab,self.run_id,self.config=actor,lab,run_id,config
        self.lock=threading.Lock()
        self.ready=threading.Event()
        self.done=threading.Event()
        self.stop_requested=threading.Event()
        self.challenge=None
        self.frame=None
        self.intent=None
        self.stop_call=None
        self.result=None
        self.error=None

    def publish_ready(self,frame):
        require(type(frame) is dict and set(frame)=={'event','port','nonce'} and frame['event']=='READY'
                and type(frame['port']) is int and 0<frame['port']<=65535
                and (not self.config.port or frame['port']==self.config.port)
                and frame['nonce']==self.challenge and self.challenge is not None,
                'CM_UNKNOWN','Invalid Peer readiness frame',409)
        with self.lock:
            require(self.frame is None or self.frame==frame,'CM_UNKNOWN','Conflicting Peer readiness frame',409)
            self.frame=frame
            self.ready.set()

    def view(self):
        return {'peer_id':self.run_id,'run_id':self.run_id,'lab':self.lab,
                'attempt_id':self.intent['attempt_id'] if self.intent else None,
                'fence':self.intent['fence'] if self.intent else None,
                'revision':self.intent['revision'] if self.intent else None,
                'state':'RUNNING' if self.frame else 'STARTING',
                'observed_side':self.config.side,'host':'127.0.0.1',
                'port':self.frame['port'] if self.frame else None,
                'nonce':self.frame['nonce'] if self.frame else None,
                'verdict':'UNKNOWN','test_only':True}
