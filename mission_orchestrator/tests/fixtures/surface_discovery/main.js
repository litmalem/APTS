// Synthetic SPA bundle for WS-DISC tests. NOT copied from any real app.
// Mixes Angular, React Router and Vue Router route shapes plus API calls so the
// pure extractor can be exercised deterministically.

/* Angular-style route table */
const routes = [
  {path:"administration",component:AdminComponent},
  {path:"score-board",component:ScoreBoardComponent},
  {path:"photo-wall",component:PhotoWallComponent,canActivate:[AuthGuard]},
  {path:"payment/:entity",component:PaymentComponent},
  {path:"",redirectTo:"/dashboard",pathMatch:"full"},
  {path:"**",component:NotFoundComponent}
];

// React Router element
function App(){ return (<Route path="/contact" element={<Contact/>}/>); }

// Vue Router config
const vueRoutes = [{ path: '/about', name: 'about', component: About }];
const router = createWebHashHistory();

// API surface
function load(){
  fetch("/api/Users");
  this.http.get(this.host+"/rest/user/whoami");
  const basket = "/api/BasketItems/"+id;
  axios.post("/rest/user/login", creds);
  return basket;
}

// noise that must be filtered out
import socket from "socket.io-client:url";
const style = "/styles.css";
const vendor = "/assets/vendor.js";
const i18nKey = "profile.title.label";
