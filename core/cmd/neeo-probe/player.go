package main

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// This page is served by the interactive diagnostics process on a
// separate loopback port. No service endpoints, bindings or app data.
const playerHTML = `<!doctype html>
<html><head><meta charset="utf-8"><title>Neeo · YouTube</title>
<style>body{margin:0;background:#141415}iframe{display:block;width:100vw;height:100vh;border:0}</style></head>
<body><div id="player"></div>
<script nonce="NONCE">
let done=false;
function finish(code){
 if(done)return;
 done=true;
 fetch(location.pathname,{method:'POST',credentials:'omit',body:code}).catch(()=>{});
}
function onYouTubeIframeAPIReady(){
 new YT.Player('player',{
   videoId:'VIDEO_ID',width:'100%',height:'100%',
   playerVars:{origin:location.origin,controls:0,playsinline:1,disablekb:1,autoplay:0},
   events:{
     onReady:e=>{
       const p=e.target;
       p.mute();
       p.playVideo();
       let first=null;
       const timer=setInterval(()=>{
         if(done){clearInterval(timer);return;}
         if(p.getPlayerState()!==YT.PlayerState.PLAYING || !p.isMuted())return;
         const t=p.getCurrentTime();
         if(!Number.isFinite(t))return;
         if(first===null)first=t;
         if(t-first>=2){
            const url=new URL(p.getVideoUrl());
            if(url.searchParams.get('v')!=='VIDEO_ID')return;
            p.pauseVideo();
            finish('playing');
         }
       },250);
     },
     onAutoplayBlocked:()=>finish('blocked'),
     onError:e=>finish([100,101,150,153].includes(e.data)?'restricted':'player_error')
   }
 });
}
</script>
<script src="https://www.youtube.com/iframe_api"></script></body></html>`

func playerHandler(host, path, nonce string, result chan<- string) http.Handler {
	page := strings.NewReplacer("VIDEO_ID", sampleVideo, "NONCE", nonce).Replace(playerHTML)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != host || r.URL.RequestURI() != path {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "strict-origin")
			w.Header().Set("Permissions-Policy", "clipboard-read=(), clipboard-write=(), microphone=(), camera=(), geolocation=()")
			w.Header().Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; script-src 'nonce-%s' https://www.youtube.com; frame-src https://www.youtube.com; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'", nonce))
			_, _ = io.WriteString(w, page)
		case http.MethodPost:
			if r.Header.Get("Origin") != "http://"+host {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 20))
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			switch code := string(b); code {
			case "playing", "restricted", "blocked", "player_error":
				select {
				case result <- code:
				default:
				}
				w.WriteHeader(http.StatusNoContent)
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
}
