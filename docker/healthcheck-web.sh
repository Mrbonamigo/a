#!/bin/sh
node -e "fetch('http://127.0.0.1:'+(process.env.AIPC_WEB_PORT||4020)+'/').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
