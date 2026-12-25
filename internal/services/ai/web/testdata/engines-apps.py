# The servers that engines-golden.txt was recorded from.
import sys
k=sys.argv[1]
if k=="aio":
    from aiohttp import web
    async def h(r): return web.Response(text="ok")
    a=web.Application(); a.router.add_get("/",h)
    web.run_app(a,port=7001,print=None)
elif k in("h11","httptools"):
    import uvicorn
    from fastapi import FastAPI
    a=FastAPI(docs_url=None)
    @a.get("/")
    def r(): return "ok"
    uvicorn.run(a,host="0.0.0.0",port=7002 if k=="h11" else 7003,http=k,log_level="critical")
elif k=="tornado":
    import tornado.web,tornado.ioloop
    class H(tornado.web.RequestHandler):
        def get(self): self.write("ok")
    tornado.web.Application([("/",H)]).listen(7004)
    tornado.ioloop.IOLoop.current().start()
