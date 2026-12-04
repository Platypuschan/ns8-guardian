//
// Copyright (C) 2023 Nethesis S.r.l.
// SPDX-License-Identifier: GPL-3.0-or-later
//
import Vue from "vue";
import VueRouter from "vue-router";
import Status from "../views/Status.vue";
import Settings from "../views/Settings.vue";
import Members from "../views/Members.vue";
import Bans from "../views/Bans.vue";
import EventSources from "../views/EventSources.vue";
import Feeds from "../views/Feeds.vue";
import Diagnosis from "../views/Diagnosis.vue";

Vue.use(VueRouter);

const routes = [
  { path: "/feeds", name: "Feeds", component: Feeds },
  { path: "/diagnosis", name: "Diagnosis", component: Diagnosis },
  {
    path: "/status",
    name: "Status",
    component: Status,
  },
  {
    path: "/",
    alias: "/settings",
    name: "Settings",
    component: Settings,
  },
  {
    path: "/members",
    name: "Members",
    component: Members,
  },
  {
    path: "/bans",
    name: "Bans",
    component: Bans,
  },
  {
    path: "/event-sources",
    name: "EventSources",
    component: EventSources,
  },
  {
    path: "/about",
    name: "About",
    // route level code-splitting
    // this generates a separate chunk (about.[hash].js) for this route
    // which is lazy-loaded when the route is visited.
    component: () => import("../views/About.vue"),
  },
];

const router = new VueRouter({
  base: import.meta.env.BASE_URL,
  routes,
});

export default router;
