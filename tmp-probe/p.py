import socket,struct,time,threading,sys
def run(rcv,shut):
    l=socket.socket()
    if rcv: l.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,rcv)
    l.bind(('127.0.0.1',0)); l.listen()
    c=socket.create_connection(l.getsockname()); s,_=l.accept()
    print('--- rcv',rcv,'shut',shut,'accepted buf',s.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF),flush=True)
    st={'sum':0,'end':None}; t0=time.time()
    def srv():
        try:
            while True:
                d=s.recv(1000)
                if not d: st['end']='eof'; break
                st['sum']+=len(d); time.sleep(.1)
        except OSError as e: st['end']=str(e)
        st['t']=time.time()
    t=threading.Thread(target=srv,daemon=True); t.start()
    c.settimeout(1); n=0
    try:
        while True: n+=c.send(b'x'*100000)
    except OSError as e: print('fill',n,e)
    at=st['sum']
    c.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
    if shut: c.shutdown(socket.SHUT_WR)
    tc=time.time(); c.close(); t.join(15)
    print('before',at,'after close',st['sum']-at,'end',st['end'],'after s',round(st.get('t',time.time())-tc,2),flush=True)
for a in [(0,0),(16384,0),(16384,1),(65536,0)]: run(*a)
