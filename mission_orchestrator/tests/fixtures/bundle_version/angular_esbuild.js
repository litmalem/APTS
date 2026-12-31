var Ei=class{full;major;minor;patch;constructor(t){this.full=t;let n=t.split(".");this.major=n[0],this.minor=n[1],this.patch=n.slice(2).join(".")}},Yh=new Ei("17.3.12");
function Qz(e,t){let n=["ng-version",Yh.full];return Ur(e,t,n)}
var Mt=new Ei("17.3.10");fetch("/rest/products/search");
