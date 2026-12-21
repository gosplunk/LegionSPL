/* Legion's approved local texture, with bounded internal flow and six-second light.
 * WebGL is optional: Canvas2D renders the same displacement field without a GPU.
 * The original IMG stays available if neither renderer works. No activity is invented.
 */
(function () {
  'use strict';
  const vertex='attribute vec2 p; varying vec2 uv; void main(){uv=(p+1.0)*.5;gl_Position=vec4(p,0.,1.);}';
  const fragment=`
    #ifdef GL_FRAGMENT_PRECISION_HIGH
    precision highp float;
    #else
    precision mediump float;
    #endif
    varying vec2 uv;
    uniform sampler2D texture0;
    uniform float time, motion, light, reveal, interiorTime;
    uniform vec2 pixel;
    void main(){
      vec2 q=vec2(uv.x,1.0-uv.y);
      float envelope=1.0-smoothstep(.23,.43,length(q-vec2(.514,.501)));
      vec2 flow=vec2(sin(q.y*10.0+time*.65)+sin(q.x*7.0-time*.47),
                     cos(q.x*9.0-time*.55)+sin(q.y*8.0+time*.43));
      vec2 sampleAt=q+flow*(.018*motion*envelope);
      if(reveal>0.0){
        vec2 shellFlow=vec2(sin(q.y*10.0+interiorTime*.65)+sin(q.x*7.0-interiorTime*.47),
                            cos(q.x*9.0-interiorTime*.55)+sin(q.y*8.0+interiorTime*.43));
        sampleAt+=shellFlow*(.012*reveal*(.50+.50*envelope));
      }
      // Integrate the pixel footprint using four finer mip samples. A single
      // coarse trilinear sample softens the medium folds along with the grain.
      vec2 d=pixel*.25;
      vec4 base=(texture2D(texture0,sampleAt+vec2(-d.x,-d.y),-1.5)
                +texture2D(texture0,sampleAt+vec2( d.x,-d.y),-1.5)
                +texture2D(texture0,sampleAt+vec2(-d.x, d.y),-1.5)
                +texture2D(texture0,sampleAt+vec2( d.x, d.y),-1.5))*.25;
      float ice=smoothstep(.14,.75,max(base.g,base.b));
      base.rgb*=1.0+light*ice;
      // Reveal a volume, rather than drawing lights over an opaque foreground.
      // At zero reveal the approved texture and work/login equations are exact.
      if(reveal>0.0){
        float radius=length(q-vec2(.514,.501));
        float retention=.18+.60*smoothstep(.18,.45,radius);
        float volume=.94*(1.0-smoothstep(.445,.48,radius));
        vec3 depth=mix(vec3(.006,.014,.037),vec3(.015,.070,.160),smoothstep(.14,.47,radius));
        float shell=base.a*retention;
        float alpha=shell+volume*(1.0-shell);
        vec3 color=(base.rgb*shell+depth*volume*(1.0-shell))/max(alpha,.0001);
        base=mix(base,vec4(color,alpha),reveal);
      }
      gl_FragColor=base;
    }`;
  const instances=new Set();
  let state=window.LegionActivity?.state().state || 'idle';
  function setState(next) {
    state=['idle','working','unknown'].includes(next)?next:'unknown';
    instances.forEach(orb=>{if(!orb.login)orb.setState(state);});
  }
  // Artistic lights, not model counts or execution telemetry. Fixed smooth paths
  // avoid random jitter; proximity connections fade instead of switching abruptly.
  const lights=[[-.20,-.18,.72],[.12,-.23,.95],[.25,-.04,.55],[.14,.20,.85],
    [-.08,.24,.48],[-.25,.04,.65],[-.035,-.065,1],[.095,.065,.40],[-.115,.115,.78]];
  let constellationSerial=0;
  class Constellation {
    constructor(orb,control) {
      this.orb=orb;this.control=control;this.pointerInside=false;this.focused=false;this.dismissed=false;
      this.detailScale=orb.login?1.6:1;this.strokeScale=orb.login?1.25:1;
      this.intent=false;this.reveal=0;this.clock=0;this.frames=0;this.timer=0;this.fade=null;
      this.pointer={x:0,y:0};this.parallax={x:0,y:0};this.connections=0;this.pulses=0;
      this.edges=[];for(let a=0;a<lights.length;a++)for(let b=a+1;b<lights.length;b++)this.edges.push({a,b,weight:0});
      this.layer=document.createElement('canvas');
      try{this.ctx=this.layer.getContext('2d',{alpha:true});}catch(_){this.ctx=null;}
      this.hasCanvas=!!this.ctx;
      if(!this.ctx)this.makeStatic();
      this.layer.classList.add('legion-orb-constellation');this.layer.dataset.orbLayer='constellation';this.layer.setAttribute('aria-hidden','true');
      orb.element.append(this.layer);
      this.onContextLost=()=>{if(!orb.dead&&this.hasCanvas)this.staticFallback();};
      if(this.hasCanvas)this.layer.addEventListener('contextlost',this.onContextLost);
      this.onEnter=e=>{if(e.pointerType==='touch')return;this.pointerInside=true;this.dismissed=false;this.updateIntent();};
      this.onLeave=()=>{this.pointerInside=false;this.pointer.x=this.pointer.y=0;if(!this.focused)this.dismissed=false;this.updateIntent();};
      this.onMove=e=>{
        if(e.pointerType==='touch'||!this.pointerInside)return;
        const box=orb.element.getBoundingClientRect();
        this.pointer.x=Math.max(-1,Math.min(1,(e.clientX-box.left)/box.width*2-1));
        this.pointer.y=Math.max(-1,Math.min(1,(e.clientY-box.top)/box.height*2-1));
      };
      this.onFocus=()=>{this.focused=control.matches(':focus-visible');this.dismissed=false;this.updateIntent();};
      this.onBlur=()=>{this.focused=false;if(!this.pointerInside)this.dismissed=false;this.updateIntent();};
      this.onKey=e=>{
        if(e.key==='Escape'&&(!orb.login||document.activeElement===control)&&(this.intent||control.dataset.orbTooltipVisible==='true')&&!document.activeElement?.closest('dialog,[role="dialog"]')){
          e.preventDefault();e.stopPropagation();this.dismissed=true;this.updateIntent();
        }
      };
      this.listeners=[['pointerenter',this.onEnter],['pointerleave',this.onLeave],['pointermove',this.onMove],['focus',this.onFocus],['blur',this.onBlur]];
      // The login decoration never takes pointer focus from credential fields.
      // Keyboard users still reach its focus target through ordinary Tab order.
      if(orb.login)this.listeners.push(['pointerdown',e=>e.preventDefault()]);
      for(const [name,fn] of this.listeners)control.addEventListener(name,fn);
      document.addEventListener('keydown',this.onKey,true);
    }
    cancelTimer(){if(this.timer)clearTimeout(this.timer);this.timer=0;}
    updateIntent() {
      this.cancelTimer();const wanted=!this.dismissed&&(this.pointerInside||this.focused);
      if(!wanted){this.target(false);return;}
      if(this.intent)return;
      if(document.hidden||!this.orb.visible)return;
      if(this.focused)this.target(true);
      else this.timer=setTimeout(()=>{this.timer=0;if(!this.orb.dead&&!document.hidden&&this.orb.visible&&!this.dismissed&&this.pointerInside)this.target(true);},200);
    }
    target(active) {
      this.control.dataset.orbTooltipVisible=String(active);
      if(this.intent===active)return;this.intent=active;
      this.orb.element.dataset.orbHover=String(active);
      if(this.orb.reduced.matches){
        this.reveal=active?1:0;this.fade=null;
        this.layer.style.transition='none';this.paint(0);
      }else this.fade={from:this.reveal,to:active?1:0,elapsed:0,duration:active?.75:.65};
      this.orb.schedule();
    }
    pause(){this.cancelTimer();}
    resume(){this.pointerInside=this.pointerInside&&this.control.matches(':hover');this.focused=this.control.matches(':focus-visible');this.updateIntent();}
    motionChanged() {
      this.fade=null;this.reveal=this.intent?1:0;
      this.layer.style.transition='none';
      this.paint(0);
    }
    moving(){return !!this.fade||(this.hasCanvas&&!this.orb.reduced.matches&&(this.intent||this.reveal>0));}
    points(time=this.clock) {
      return lights.map(([x,y,z],i)=>({
        x:.514+x+Math.sin(time*(.29+i*.017)+i*1.73)*(.014+.012*z)+this.parallax.x*.026*z,
        y:.501+y+Math.cos(time*(.23+i*.021)+i*2.19)*(.013+.010*z)+this.parallax.y*.026*z,
        z,brightness:.64+.19*Math.sin(time*(.43+i*.037)+i*1.81)
      }));
    }
    nearby(points) {
      const degree=new Uint8Array(lights.length),chosen=new Set();
      const sorted=this.edges.map(e=>({edge:e,distance:Math.hypot(points[e.a].x-points[e.b].x,points[e.a].y-points[e.b].y)})).sort((a,b)=>a.distance-b.distance);
      for(const {edge,distance} of sorted){
        if(chosen.size===7)break;
        if(distance<.34&&degree[edge.a]<2&&degree[edge.b]<2){chosen.add(edge);degree[edge.a]++;degree[edge.b]++;}
      }
      return chosen;
    }
    paint(dt) {
      try{this.paintFrame(dt);}catch(_){this.staticFallback(false);}
    }
    staticFallback(reschedule=true) {
      // Decoration failure cannot interrupt the authoritative work renderer.
      this.layer.removeEventListener('contextlost',this.onContextLost);this.layer.remove();this.ctx=null;this.hasCanvas=false;this.pulses=0;this.surface=null;
      this.makeStatic();this.layer.classList.add('legion-orb-constellation');this.layer.dataset.orbLayer='constellation';this.layer.setAttribute('aria-hidden','true');
      this.layer.style.opacity=String(this.reveal);this.orb.element.append(this.layer);if(reschedule)this.orb.schedule();
    }
    paintFrame(dt) {
      const reduced=this.orb.reduced.matches;
      if(!reduced&&this.hasCanvas){
        this.clock+=dt;
        const smooth=1-Math.exp(-dt/.22);this.parallax.x+=(this.pointer.x-this.parallax.x)*smooth;this.parallax.y+=(this.pointer.y-this.parallax.y)*smooth;
      }else this.parallax.x=this.parallax.y=0;
      if(this.fade){
        this.fade.elapsed+=dt;const p=Math.min(1,this.fade.elapsed/this.fade.duration),ease=p*p*(3-2*p);
        this.reveal=this.fade.from+(this.fade.to-this.fade.from)*ease;
        if(p===1)this.fade=null;
      }
      this.layer.style.opacity=String(this.reveal);
      // The all-graphics fallback crossfades a local-texture shell and dark SVG
      // sphere. A healthy core already paints that composition in its own path.
      if(!this.hasCanvas){this.staticSurface.style.display=this.orb.ready?'none':'';return;}
      const size=Math.min(this.orb.login?320:160,this.orb.renderSize()),cssSize=this.orb.element.getBoundingClientRect().width;
      if(this.layer.width!==size||this.layer.height!==size){this.layer.width=this.layer.height=size;}
      const ctx=this.ctx;ctx.setTransform(size,0,0,size,0,0);ctx.clearRect(0,0,1,1);
      if(this.reveal===0){this.connections=this.pulses=0;return;}
      const t=reduced?0:this.clock,points=this.points(t),chosen=this.nearby(points);
      if(!this.orb.ready&&this.orb.img.complete&&this.orb.img.naturalWidth){
        this.prepareSurface(size);ctx.drawImage(this.surface,0,0,1,1);
      }
      ctx.save();ctx.beginPath();ctx.arc(.514,.501,.46,0,Math.PI*2);ctx.clip();
      // Three sparse rim wisps deform independently, rather than rotating as a
      // rigid ring. Hover has its own clock; work/login breathing is independent.
      for(let i=0;i<3;i++){
        const angle=[-2.1,.4,2.15][i]+.055*Math.sin(t*.28+i),r=.40+.020*Math.sin(t*.34+i*2);
        const p=(a,j)=>{const depth=r+.014*Math.sin(t*.43+i*1.7+j*.9);return{x:.514+Math.cos(a)*depth,y:.501+Math.sin(a)*depth};};
        const a=p(angle-.42,0),b=p(angle-.14,1),c=p(angle+.16,2),d=p(angle+.45,3);
        const gradient=ctx.createLinearGradient(a.x,a.y,d.x,d.y),breath=.26+.065*Math.sin(t*Math.PI/3+i*1.5);
        gradient.addColorStop(0,'rgba(44,124,255,0)');gradient.addColorStop(.5,`rgba(92,192,255,${breath})`);gradient.addColorStop(1,'rgba(44,124,255,0)');
        ctx.strokeStyle=gradient;ctx.lineWidth=.85*this.strokeScale/cssSize;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.bezierCurveTo(b.x,b.y,c.x,c.y,d.x,d.y);ctx.stroke();
      }
      this.connections=0;this.pulses=0;
      for(let i=0;i<this.edges.length;i++){
        const edge=this.edges[i],target=chosen.has(edge)?1:0;
        edge.weight=reduced?target:edge.weight+(target-edge.weight)*(1-Math.exp(-dt/1.15));
        if(edge.weight<.025)continue;this.connections++;
        const a=points[edge.a],b=points[edge.b],dx=b.x-a.x,dy=b.y-a.y,length=Math.hypot(dx,dy);
        const bend=.018*Math.sin(t*.18+i*.71),cx=(a.x+b.x)/2-dy/length*bend,cy=(a.y+b.y)/2+dx/length*bend;
        // Give the sparse paths real pixel coverage at the 48px navigation size.
        // Subpixel strokes at lower alpha disappeared into the blue texture.
        ctx.strokeStyle=`rgba(104,189,246,${.70*edge.weight})`;ctx.lineWidth=.75*this.strokeScale/cssSize;
        ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.quadraticCurveTo(cx,cy,b.x,b.y);ctx.stroke();
        const cycle=14+(i%4)*2.5,phase=(t+i*3.13)%cycle;
        if(!reduced&&phase<2.8&&edge.weight>.4){
          const p=phase/2.8,u=1-p,x=u*u*a.x+2*u*p*cx+p*p*b.x,y=u*u*a.y+2*u*p*cy+p*p*b.y;
          const alpha=Math.sin(p*Math.PI)*.88*edge.weight;ctx.fillStyle=`rgba(172,231,255,${alpha})`;
          ctx.beginPath();ctx.arc(x,y,.72*this.detailScale/cssSize,0,Math.PI*2);ctx.fill();this.pulses++;
        }
      }
      for(const p of [...points].sort((a,b)=>a.z-b.z)){
        const radius=(1.5+.65*p.z)*this.detailScale/cssSize,glow=ctx.createRadialGradient(p.x,p.y,0,p.x,p.y,radius);
        glow.addColorStop(0,`rgba(112,213,255,${p.brightness*.48})`);glow.addColorStop(.35,`rgba(58,157,255,${p.brightness*.22})`);glow.addColorStop(1,'rgba(31,91,224,0)');
        ctx.fillStyle=glow;ctx.beginPath();ctx.arc(p.x,p.y,radius,0,Math.PI*2);ctx.fill();
        // Crisp light cores; size-specific radii keep the surrounding glow quiet.
        ctx.fillStyle=`rgba(203,242,255,${p.brightness*(.88+.12*p.z)})`;ctx.beginPath();ctx.arc(p.x,p.y,(.92+.24*p.z)*this.detailScale/cssSize,0,Math.PI*2);ctx.fill();
      }
      ctx.restore();this.frames++;
    }
    prepareSurface(size) {
      if(this.surface?.width===size)return;
      const surface=document.createElement('canvas');surface.width=surface.height=size;
      const ctx=surface.getContext('2d');if(!ctx)throw new Error('Canvas surface unavailable');
      ctx.setTransform(size,0,0,size,0,0);ctx.drawImage(this.orb.img,0,0,1,1);
      const mask=ctx.createRadialGradient(.514,.501,0,.514,.501,.45);
      mask.addColorStop(0,'rgba(0,0,0,.18)');mask.addColorStop(.4,'rgba(0,0,0,.18)');mask.addColorStop(.7,'rgba(0,0,0,.48)');mask.addColorStop(1,'rgba(0,0,0,.78)');
      ctx.globalCompositeOperation='destination-in';ctx.fillStyle=mask;ctx.fillRect(0,0,1,1);
      const volume=ctx.createRadialGradient(.514,.501,0,.514,.501,.48);
      volume.addColorStop(0,'rgba(2,4,9,.94)');volume.addColorStop(.3,'rgba(2,4,9,.94)');volume.addColorStop(.927,'rgba(4,18,41,.94)');volume.addColorStop(1,'rgba(4,18,41,0)');
      ctx.globalCompositeOperation='destination-over';ctx.fillStyle=volume;ctx.fillRect(0,0,1,1);
      this.surface=surface;
    }
    makeStatic() {
      const ns='http://www.w3.org/2000/svg',svg=document.createElementNS(ns,'svg');svg.setAttribute('viewBox','0 0 100 100');
      const defs=document.createElementNS(ns,'defs'),id=`legion-constellation-volume-${++constellationSerial}`;
      const radial=(suffix,r,stops)=>{
        const gradient=document.createElementNS(ns,'radialGradient');gradient.id=id+suffix;
        for(const [key,value] of [['gradientUnits','userSpaceOnUse'],['cx','51.4'],['cy','50.1'],['r',String(r)]])gradient.setAttribute(key,value);
        for(const [offset,color,opacity] of stops){const stop=document.createElementNS(ns,'stop');stop.setAttribute('offset',offset);stop.setAttribute('stop-color',color);stop.setAttribute('stop-opacity',opacity);gradient.append(stop);}defs.append(gradient);return gradient.id;
      };
      const volume=radial('-depth',48,[['0','#020409','.94'],['.3','#020409','.94'],['.927','#041229','.94'],['1','#041229','0']]);
      const retention=radial('-retention',45,[['0','white','.18'],['.4','white','.18'],['.7','white','.48'],['1','white','.78']]);
      const mask=document.createElementNS(ns,'mask');mask.id=id+'-mask';mask.setAttribute('mask-type','alpha');
      const maskRect=document.createElementNS(ns,'rect');maskRect.setAttribute('width','100');maskRect.setAttribute('height','100');maskRect.setAttribute('fill',`url(#${retention})`);mask.append(maskRect);defs.append(mask);
      this.staticSurface=document.createElementNS(ns,'g');
      const sphere=document.createElementNS(ns,'circle');sphere.setAttribute('cx','51.4');sphere.setAttribute('cy','50.1');sphere.setAttribute('r','48');sphere.setAttribute('fill',`url(#${volume})`);
      const shell=document.createElementNS(ns,'image');shell.setAttribute('href',this.orb.img.currentSrc||this.orb.img.src);shell.setAttribute('width','100');shell.setAttribute('height','100');shell.setAttribute('mask',`url(#${mask.id})`);
      this.staticSurface.append(sphere,shell);svg.append(defs,this.staticSurface);
      this.staticSurface.style.display=this.orb.ready?'none':'';
      const points=this.points(0),chosen=this.nearby(points);
      const radiusScale=this.orb.login?this.detailScale*48/Math.max(24,this.orb.element.getBoundingClientRect().width):1;
      for(const e of chosen){const a=points[e.a],b=points[e.b],line=document.createElementNS(ns,'path');line.setAttribute('d',`M ${a.x*100} ${a.y*100} L ${b.x*100} ${b.y*100}`);line.setAttribute('stroke','#68BDF6');line.setAttribute('stroke-width',String(.75*this.strokeScale));line.setAttribute('vector-effect','non-scaling-stroke');line.setAttribute('opacity','.70');svg.append(line);}
      for(const p of points)for(const [r,fill,opacity] of [[4,'#399EFF','.18'],[2+.5*p.z,'#CBF2FF',String(p.brightness*(.88+.12*p.z))]]){
        const c=document.createElementNS(ns,'circle');c.setAttribute('cx',p.x*100);c.setAttribute('cy',p.y*100);c.setAttribute('r',r*radiusScale);c.setAttribute('fill',fill);c.setAttribute('opacity',opacity);svg.append(c);
      }
      this.connections=chosen.size;this.layer=svg;
    }
    snapshot(){return Object.freeze({intent:this.intent,reveal:this.reveal,clock:this.clock,frames:this.frames,nodes:lights.length,connections:this.connections,pulses:this.pulses,parallax:Object.freeze({...this.parallax}),timerPending:!!this.timer,renderer:this.hasCanvas?'canvas2d':'static-svg',backingSize:this.hasCanvas?this.layer.width:0});}
    destroy(){this.cancelTimer();for(const [name,fn] of this.listeners)this.control.removeEventListener(name,fn);document.removeEventListener('keydown',this.onKey,true);this.layer.removeEventListener('contextlost',this.onContextLost);this.layer.remove();delete this.control.dataset.orbTooltipVisible;delete this.orb.element.dataset.orbHover;this.ctx=null;this.fade=null;this.surface=this.staticSurface=null;}
  }
  class Orb {
    constructor(element) {
      this.element=element;this.login=element.dataset.orbMode==='login';
      this.state=this.login?'login':state;this.visible=true;this.dead=false;
      element.dataset.orbMounted='true';element.dataset.orbPaused=String(document.hidden);
      this.phase=0;this.clock=0;this.energy=0;this.last=0;this.frames=0;this.raf=0;this.loopLast=0;this.coreDirty=false;this.paintedReveal=0;
      this.reduced=window.matchMedia('(prefers-reduced-motion: reduce)');
      this.img=element.querySelector('img');
      this.onVisibility=()=>{this.element.dataset.orbPaused=String(document.hidden||!this.visible);this.last=this.loopLast=0;if(document.hidden||!this.visible)this.constellation?.pause();else this.constellation?.resume();this.schedule();};
      this.onMotion=()=>{this.last=this.loopLast=0;this.constellation?.motionChanged();this.schedule(true);};
      this.onLoss=e=>{e.preventDefault();this.init2D('WebGL context lost');};
      document.addEventListener('visibilitychange',this.onVisibility);
      this.reduced.addEventListener('change',this.onMotion);
      if(window.IntersectionObserver){
        this.observer=new IntersectionObserver(entries=>{
          this.visible=entries[0].isIntersecting;this.onVisibility();
        });this.observer.observe(element);
      }
      if(window.ResizeObserver){
        this.resizeObserver=new ResizeObserver(()=>{
          const size=this.renderSize();
          if(!this.coreMoving()&&this.ready&&this.canvas?.width===size&&this.canvas?.height===size)return;
          this.last=this.loopLast=0;this.schedule(true);
        });
        this.resizeObserver.observe(element);
      }
      const control=element.closest(this.login?'.login-orb-control':'.sidebar-rail .rail-logo');
      if(control)this.constellation=new Constellation(this,control);
      this.setState(this.state);this.init();
    }
    makeCanvas() {
      const canvas=document.createElement('canvas');
      canvas.setAttribute('aria-hidden','true');canvas.className='legion-orb-canvas';
      this.canvas=canvas;return canvas;
    }
    withImage(canvas, upload) {
      const ready=()=>{
        if(this.dead || this.canvas!==canvas)return;
        try{upload();this.ready=true;this.element.dataset.orbRenderer=this.renderer;this.schedule(true);}
        catch(_){
          if(this.renderer==='webgl')this.init2D('WebGL texture initialization failed');
          else{this.disposeGraphics();this.element.dataset.orbFallbackReason='Canvas image initialization failed';}
        }
      };
      if(this.img.complete && this.img.naturalWidth)ready();
      else{
        this.onImageLoad=ready;this.onImageError=()=>this.disposeGraphics();
        this.img.addEventListener('load',ready,{once:true});
        this.img.addEventListener('error',this.onImageError,{once:true});
      }
    }
    init() {
      if(this.dead || !this.img)return;
      const canvas=this.makeCanvas();
      try{
        const gl=canvas.getContext('webgl',{alpha:true,antialias:false,premultipliedAlpha:false,depth:false,stencil:false,preserveDrawingBuffer:false,powerPreference:'low-power'});
        if(!gl)throw new Error('WebGL unavailable');
        this.gl=gl;this.renderer='webgl';
        const shader=(type,source)=>{
          const s=gl.createShader(type);gl.shaderSource(s,source);gl.compileShader(s);
          if(!gl.getShaderParameter(s,gl.COMPILE_STATUS)){gl.deleteShader(s);throw new Error('Shader unavailable');}
          return s;
        };
        this.vs=shader(gl.VERTEX_SHADER,vertex);this.fs=shader(gl.FRAGMENT_SHADER,fragment);
        this.program=gl.createProgram();gl.attachShader(this.program,this.vs);gl.attachShader(this.program,this.fs);gl.linkProgram(this.program);
        if(!gl.getProgramParameter(this.program,gl.LINK_STATUS))throw new Error('Program unavailable');
        gl.useProgram(this.program);this.buffer=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,this.buffer);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array([-1,-1,1,-1,-1,1,1,1]),gl.STATIC_DRAW);
        const location=gl.getAttribLocation(this.program,'p');gl.enableVertexAttribArray(location);gl.vertexAttribPointer(location,2,gl.FLOAT,false,0,0);
        this.uniforms={};['time','motion','light','reveal','interiorTime'].forEach(n=>this.uniforms[n]=gl.getUniformLocation(this.program,n));
        this.uniforms.pixel=gl.getUniformLocation(this.program,'pixel');
        this.texture=gl.createTexture();gl.bindTexture(gl.TEXTURE_2D,this.texture);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.CLAMP_TO_EDGE);gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.CLAMP_TO_EDGE);
        canvas.addEventListener('webglcontextlost',this.onLoss);this.element.appendChild(canvas);
        this.withImage(canvas,()=>{
          gl.bindTexture(gl.TEXTURE_2D,this.texture);
          gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,this.img);
          // A 512px texture at rail size needs area filtering, not sparse samples.
          // Keep WebGL1's valid linear fallback for any future non-power-of-two image.
          const powerOfTwo=n=>n>0&&(n&(n-1))===0;
          if(powerOfTwo(this.img.naturalWidth)&&powerOfTwo(this.img.naturalHeight)){
            gl.generateMipmap(gl.TEXTURE_2D);
            gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,gl.LINEAR_MIPMAP_LINEAR);
          }
        });
      }catch(_){this.init2D('WebGL unavailable or initialization failed');}
    }
    init2D(reason) {
      if(this.dead)return;
      this.disposeGraphics();this.element.dataset.orbFallbackReason=reason;
      const canvas=this.makeCanvas();
      try{
        this.ctx=canvas.getContext('2d',{alpha:true});
        if(!this.ctx)throw new Error('Canvas unavailable');
        this.renderer='canvas2d';this.element.appendChild(canvas);
        this.withImage(canvas,()=>{
          // Prefilter once at the current drawing resolution, before displacement.
          // Direct bilinear reads from 512px previously aliased the fine source grain.
          this.prepare2D(this.renderSize());
        });
      }catch(_){this.disposeGraphics();this.element.dataset.orbFallbackReason='Canvas rendering unavailable';}
    }
    prepare2D(size) {
      // Retain medium fold detail in a finer prefilter, then integrate four
      // samples per output pixel. This is antialiasing, without a blur/sharpen pass.
      const sourceSize=Math.min(this.img.naturalWidth,size*3);
      const source=document.createElement('canvas');source.width=sourceSize;source.height=sourceSize;
      const ctx=source.getContext('2d',{willReadFrequently:true});
      if(!ctx)throw new Error('Canvas unavailable');
      ctx.imageSmoothingEnabled=true;ctx.imageSmoothingQuality='high';
      ctx.drawImage(this.img,0,0,sourceSize,sourceSize);
      this.sourcePixels=ctx.getImageData(0,0,sourceSize,sourceSize).data;
      this.sourceWidth=sourceSize;this.sourceHeight=sourceSize;
      this.output=this.ctx.createImageData(size,size);
      this.envelope=new Float32Array(size*size);
      this.xSin=new Float32Array(size);this.xCos=new Float32Array(size);
      this.ySin=new Float32Array(size);this.yFlow=new Float32Array(size);
      if(this.constellation){
        this.retention=new Float32Array(size*size);this.volume=new Float32Array(size*size);this.depth=new Float32Array(size*size);
        this.shellXSin=new Float32Array(size);this.shellXCos=new Float32Array(size);this.shellYSin=new Float32Array(size);this.shellYFlow=new Float32Array(size);
      }
      for(let y=0;y<size;y++)for(let x=0;x<size;x++){
        const r=Math.hypot((x+.5)/size-.514,(y+.5)/size-.501);
        const t=Math.max(0,Math.min(1,(r-.23)/.20));
        this.envelope[y*size+x]=1-t*t*(3-2*t);
        if(this.constellation){
          const smooth=(lo,hi)=>{const a=Math.max(0,Math.min(1,(r-lo)/(hi-lo)));return a*a*(3-2*a);};
          const i=y*size+x;this.retention[i]=.18+.60*smooth(.18,.45);
          this.volume[i]=.94*(1-smooth(.445,.48));this.depth[i]=smooth(.14,.47);
        }
      }
    }
    draw2D(size,motion,light,reveal) {
      if(!this.output || this.output.width!==size)this.prepare2D(size);
      const p=this.sourcePixels,out=this.output.data,sw=this.sourceWidth,sh=this.sourceHeight;
      const amount=.018*motion,t=this.phase,footprint=.25*sw/size;
      const xs=new Int32Array(4),ys=new Int32Array(4),wx=new Float64Array(4),wy=new Float64Array(4);
      // Combine the two bilinear kernels per axis. At retina size their texels
      // overlap: this evaluates the same four taps with nine reads rather than16.
      const axis=(center,limit,indices,weights)=>{
        const lo=Math.max(0,Math.min(limit-1.001,center-footprint));
        const hi=Math.max(0,Math.min(limit-1.001,center+footprint));
        const a=Math.floor(lo),b=Math.floor(hi),f=lo-a,g=hi-b;
        indices[0]=a;indices[1]=a+1;weights[0]=(1-f)*.5;weights[1]=f*.5;
        if(b===a){weights[0]+=(1-g)*.5;weights[1]+=g*.5;return 2;}
        if(b===a+1){weights[1]+=(1-g)*.5;indices[2]=b+1;weights[2]=g*.5;return 3;}
        indices[2]=b;indices[3]=b+1;weights[2]=(1-g)*.5;weights[3]=g*.5;return 4;
      };
      // Compute sine waves once per row/column, never per pixel.
      for(let n=0;n<size;n++){
        const q=(n+.5)/size;
        this.xSin[n]=Math.sin(q*7-t*.47);this.xCos[n]=Math.cos(q*9-t*.55);
        this.ySin[n]=Math.sin(q*10+t*.65);this.yFlow[n]=Math.sin(q*8+t*.43);
        if(reveal>0){
          const clock=this.reduced.matches?0:this.constellation.clock;
          this.shellXSin[n]=Math.sin(q*7-clock*.47);this.shellXCos[n]=Math.cos(q*9-clock*.55);
          this.shellYSin[n]=Math.sin(q*10+clock*.65);this.shellYFlow[n]=Math.sin(q*8+clock*.43);
        }
      }
      let pixel=0;
      for(let y=0;y<size;y++)for(let x=0;x<size;x++,pixel++){
        const a=amount*this.envelope[pixel];
        const shell=reveal>0?.012*reveal*(.50+.50*this.envelope[pixel]):0;
        const sx=((x+.5)/size+a*(this.ySin[y]+this.xSin[x])+(shell? shell*(this.shellYSin[y]+this.shellXSin[x]):0))*sw-.5;
        const sy=((y+.5)/size+a*(this.xCos[x]+this.yFlow[y])+(shell? shell*(this.shellXCos[x]+this.shellYFlow[y]):0))*sh-.5;
        const k=pixel*4;
        // Accumulate in floats; clamp/round only once after footprint integration.
        let red=0,green=0,blue=0,alpha=0;
        const nx=axis(sx,sw,xs,wx),ny=axis(sy,sh,ys,wy);
        for(let iy=0;iy<ny;iy++)for(let ix=0;ix<nx;ix++){
          const i=(ys[iy]*sw+xs[ix])*4,w=wx[ix]*wy[iy];
          red+=p[i]*w;green+=p[i+1]*w;blue+=p[i+2]*w;alpha+=p[i+3]*w;
        }
        out[k]=red;out[k+1]=green;out[k+2]=blue;out[k+3]=alpha;
        let ice=Math.max(0,Math.min(1,(Math.max(out[k+1],out[k+2])/255-.14)/.61));
        ice=ice*ice*(3-2*ice);const gain=1+light*ice;
        out[k]*=gain;out[k+1]*=gain;out[k+2]*=gain;
        if(reveal>0){
          const shellAlpha=out[k+3]/255*this.retention[pixel],volumeAlpha=this.volume[pixel]*(1-shellAlpha);
          const composedAlpha=shellAlpha+volumeAlpha,depth=this.depth[pixel];
          const blend=(value,dark)=>value*(1-reveal)+(value*shellAlpha+dark*255*volumeAlpha)/Math.max(composedAlpha,.0001)*reveal;
          out[k]=blend(out[k],.006+.009*depth);out[k+1]=blend(out[k+1],.014+.056*depth);out[k+2]=blend(out[k+2],.037+.123*depth);
          out[k+3]=out[k+3]*(1-reveal)+composedAlpha*255*reveal;
        }
      }
      this.ctx.putImageData(this.output,0,0);
    }
    setState(next) {this.state=next;this.element.dataset.orbState=next;this.schedule();}
    coreMoving(){return !this.reduced.matches && (this.login || this.state==='working' || this.energy>.002);}
    moving(){return (this.ready&&this.coreMoving())||!!this.constellation?.moving();}
    compositionMoving(){return this.ready&&this.constellation?.hasCanvas&&!this.reduced.matches&&this.constellation.reveal>0;}
    compositionDirty(){return this.paintedReveal!==(this.constellation?.reveal||0);}
    renderSize(){return Math.min(320,Math.max(24,Math.round(this.element.getBoundingClientRect().width*Math.min(window.devicePixelRatio||1,2))));}
    schedule(force=false) {
      if(force)this.coreDirty=true;
      if(this.raf){cancelAnimationFrame(this.raf);this.raf=0;}
      if(this.dead || (!this.ready&&!this.constellation?.moving()&&!this.compositionDirty()) || document.hidden || !this.visible)return;
      if(force || this.coreDirty || this.compositionDirty() || this.moving())this.raf=requestAnimationFrame(t=>this.draw(t));
    }
    draw(now) {
      this.raf=0;if(this.dead || (!this.ready&&!this.constellation?.moving()&&!this.compositionDirty()) || document.hidden || !this.visible)return;
      const loopDt=this.loopLast?Math.min((now-this.loopLast)/1000,.15):1/24;
      if(this.loopLast && now-this.loopLast<1000/24-1){this.raf=requestAnimationFrame(t=>this.draw(t));return;}
      this.loopLast=now;
      if(this.constellation&&(this.constellation.moving()||this.coreDirty))this.constellation.paint(loopDt);
      const reveal=this.constellation?.reveal||0,advance=this.ready&&(this.coreMoving()||this.coreDirty);
      if(!this.ready){this.img.style.opacity=String(1-reveal);this.paintedReveal=reveal;this.coreDirty=false;}
      if(this.ready&&(advance||this.compositionDirty()||this.compositionMoving())){
      if(advance){
      const dt=this.last?Math.min((now-this.last)/1000,.15):1/24;
      this.last=now;this.coreDirty=false;
      const target=this.reduced.matches?0:(this.login?.8:this.state==='working'?1:0);
      this.energy+=(target-this.energy)*(1-Math.exp(-dt/1.05));
      if(this.reduced.matches)this.energy=0;
      this.clock+=dt;this.phase+=dt*(this.login?.75:.75+.4*this.energy);
      }
      const breathing=this.reduced.matches?0:(.5-.5*Math.cos(this.clock*2*Math.PI/6));
      const motion=this.reduced.matches?0:this.energy;
      const light=this.reduced.matches?0:this.energy*(.035+.19*breathing);
      try{
        // 24fps max and DPR<=2. Both paths cover a 148px login at DPR2 (296²).
        const size=this.renderSize();
        if(this.canvas.width!==size || this.canvas.height!==size){this.canvas.width=size;this.canvas.height=size;if(this.gl)this.gl.viewport(0,0,size,size);}
        if(this.renderer==='canvas2d')this.draw2D(size,motion,light,reveal);
        else{
          const gl=this.gl;
          gl.uniform1f(this.uniforms.time,this.phase);gl.uniform1f(this.uniforms.motion,motion);gl.uniform1f(this.uniforms.light,light);
          gl.uniform1f(this.uniforms.reveal,reveal);gl.uniform1f(this.uniforms.interiorTime,this.reduced.matches?0:(this.constellation?.clock||0));
          gl.uniform2f(this.uniforms.pixel,1/size,1/size);
          gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);gl.drawArrays(gl.TRIANGLE_STRIP,0,4);
        }
        this.canvas.style.opacity='1';this.img.style.opacity='0';this.paintedReveal=reveal;this.frames++;
      }catch(_){
        if(this.renderer==='webgl')this.init2D('WebGL drawing failed');
        else{this.disposeGraphics();this.element.dataset.orbFallbackReason='Canvas drawing failed';}
        return;
      }
      }
      if(this.moving())this.raf=requestAnimationFrame(t=>this.draw(t));
    }
    fallback() {
      this.ready=false;if(this.raf)cancelAnimationFrame(this.raf);this.raf=0;
      if(this.canvas)this.canvas.style.opacity='0';if(this.img)this.img.style.opacity=this.dead?'1':String(1-(this.constellation?.reveal||0));
      this.element.dataset.orbRenderer='static';
      if(!this.dead&&this.constellation?.reveal)this.constellation.paint(0);
    }
    disposeGraphics() {
      this.fallback();
      if(this.img){if(this.onImageLoad)this.img.removeEventListener('load',this.onImageLoad);if(this.onImageError)this.img.removeEventListener('error',this.onImageError);}
      if(this.canvas){this.canvas.removeEventListener('webglcontextlost',this.onLoss);this.canvas.remove();}
      if(this.gl){const g=this.gl;g.deleteTexture(this.texture);g.deleteBuffer(this.buffer);g.deleteProgram(this.program);g.deleteShader(this.vs);g.deleteShader(this.fs);}
      this.gl=null;this.canvas=null;this.ctx=null;this.output=null;this.sourcePixels=null;
      this.envelope=this.xSin=this.xCos=this.ySin=this.yFlow=null;
      this.retention=this.volume=this.depth=this.shellXSin=this.shellXCos=this.shellYSin=this.shellYFlow=null;
      if(!this.dead&&this.constellation?.moving())this.schedule();
    }
    destroy() {
      if(this.dead)return;this.dead=true;this.constellation?.destroy();this.disposeGraphics();
      delete this.element.dataset.orbMounted;this.element.dataset.orbPaused='true';
      document.removeEventListener('visibilitychange',this.onVisibility);this.reduced.removeEventListener('change',this.onMotion);
      if(this.observer)this.observer.disconnect();if(this.resizeObserver)this.resizeObserver.disconnect();instances.delete(this);
    }
  }
  function mount(root=document) {
    root.querySelectorAll('[data-legion-orb]').forEach(element=>{
      if(!Array.from(instances).some(orb=>orb.element===element)){const orb=new Orb(element);instances.add(orb);}
    });
  }
  function destroy(root=document){instances.forEach(orb=>{if(root===document || root===orb.element || root.contains(orb.element))orb.destroy();});}
  const observe=new MutationObserver(()=>{instances.forEach(orb=>{if(!orb.element.isConnected)orb.destroy();});});
  window.LegionOrb={mount,destroy,setState,inspect(element){const orb=[...instances].find(o=>o.element===element);return orb?Object.freeze({login:orb.login,state:orb.state,phase:orb.phase,clock:orb.clock,energy:orb.energy,frames:orb.frames,scheduled:!!orb.raf,renderer:orb.renderer,constellation:orb.constellation?.snapshot()||null}):null;}};
  document.addEventListener('legion:activity',event=>setState(event.detail?.state));
  function start(){mount();observe.observe(document.body,{childList:true,subtree:true});}
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',start,{once:true});else start();
  window.addEventListener('pagehide',()=>{destroy();observe.disconnect();});
  window.addEventListener('pageshow',event=>{if(event.persisted)start();});
})();
