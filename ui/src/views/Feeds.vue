<template>
  <cv-grid fullWidth>
    <cv-row
      ><cv-column class="page-title"
        ><h2>{{ $t("feeds.title") }}</h2></cv-column
      ></cv-row
    >
    <cv-row
      ><cv-column>
        <p class="mg-bottom-md">{{ $t("feeds.help") }}</p>
        <NsInlineNotification
          v-if="error"
          kind="error"
          :title="$t('c.error')"
          :description="error"
          :showCloseButton="false"
        />
        <p class="mg-bottom-md">
          {{ $t("feeds.runtime") }}: {{ runtimeState(runtime) }} ·
          {{ $t("feeds.checked") }}: {{ when(runtime.checked_at) }}
        </p>
        <NsButton type="button" kind="ghost" :disabled="busy" @click="load">{{
          $t("c.refresh")
        }}</NsButton>
        <cv-tile light class="mg-bottom-lg">
          <h4 class="mg-bottom-md">
            {{ $t(editing ? "feeds.edit" : "feeds.add") }}
          </h4>
          <cv-form @submit.prevent="save">
            <cv-text-input
              v-model="form.id"
              :label="$t('feeds.id')"
              :helper-text="$t('feeds.idHelp')"
              :disabled="busy || editing"
              class="mg-bottom-md"
            />
            <cv-text-input
              v-model="form.url"
              :label="$t('feeds.url')"
              :helper-text="$t('feeds.urlHelp')"
              :disabled="busy"
              class="mg-bottom-md"
            />
            <cv-number-input
              v-model="form.interval"
              :label="$t('feeds.interval')"
              :min="300"
              :max="604800"
              :disabled="busy"
              class="mg-bottom-md"
            />
            <cv-number-input
              v-model="form.max_age"
              :label="$t('feeds.maxAge')"
              :min="300"
              :max="604800"
              :disabled="busy"
              class="mg-bottom-md"
            />
            <cv-checkbox
              value="enabled"
              :label="$t('feeds.enabled')"
              :checked="form.enabled"
              :disabled="busy"
              @change="form.enabled = $event"
            />
            <cv-checkbox
              value="enforce"
              :label="$t('feeds.enforce')"
              :checked="form.enforce"
              :disabled="busy"
              @change="form.enforce = $event"
            />
            <NsInlineNotification
              kind="warning"
              :title="$t('feeds.enforce')"
              :description="$t('feeds.enforceWarning')"
              :showCloseButton="false"
              class="mg-bottom-md"
            />
            <NsButton type="button" :disabled="busy" @click="save">{{
              $t("feeds.save")
            }}</NsButton>
            <NsButton
              type="button"
              kind="ghost"
              :disabled="busy"
              @click="reset"
              >{{ $t("c.cancel") }}</NsButton
            >
          </cv-form>
        </cv-tile>
        <cv-tile v-if="!feeds.length && !busy" light
          ><NsEmptyState :title="$t('feeds.empty')"
        /></cv-tile>
        <cv-data-table v-else :columns="columns">
          <template slot="data"
            ><cv-data-table-row
              v-for="feed in feeds"
              :key="feed.id"
              :value="feed.id"
            >
              <cv-data-table-cell>{{ feed.id }}</cv-data-table-cell>
              <cv-data-table-cell>{{ mode(feed) }}</cv-data-table-cell>
              <cv-data-table-cell>{{ feedState(feed) }}</cv-data-table-cell>
              <cv-data-table-cell>{{
                feed.count == null ? $t("feeds.unknown") : feed.count
              }}</cv-data-table-cell>
              <cv-data-table-cell>{{
                when(feed.last_success)
              }}</cv-data-table-cell>
              <cv-data-table-cell>{{
                when(feed.expires_at)
              }}</cv-data-table-cell>
              <cv-data-table-cell>
                <NsButton
                  type="button"
                  kind="ghost"
                  size="small"
                  :disabled="busy"
                  @click="edit(feed)"
                  >{{ $t("feeds.edit") }}</NsButton
                >
                <NsButton
                  type="button"
                  kind="ghost"
                  size="small"
                  :disabled="busy || feed.enabled !== true"
                  @click="refresh(feed.id)"
                  >{{ $t("feeds.download") }}</NsButton
                >
                <NsButton
                  type="button"
                  kind="danger--ghost"
                  size="small"
                  :disabled="busy"
                  @click="toRemove = feed.id"
                  >{{ $t("c.remove") }}</NsButton
                >
              </cv-data-table-cell>
            </cv-data-table-row></template
          >
        </cv-data-table>
      </cv-column></cv-row
    >
    <NsDangerDeleteModal
      :isShown="!!toRemove"
      :name="toRemove"
      :title="$t('c.removeTitle')"
      :warning="$t('feeds.removeWarning')"
      :description="$t('feeds.removeHelp', { id: toRemove })"
      :typeToConfirm="$t('c.typeToConfirm', { name: toRemove })"
      :cancelLabel="$t('c.cancel')"
      :deleteLabel="$t('c.removeConfirm')"
      @hide="toRemove = ''"
      @confirmDelete="remove(toRemove)"
    />
  </cv-grid>
</template>
<script>
import task from "../task";
export default {
  name: "Feeds",
  mixins: [task],
  data: () => ({
    disposed: false,
    now: Date.now(),
    clock: null,
    request: 0,
    busy: false,
    error: "",
    feeds: [],
    runtime: {},
    editing: false,
    toRemove: "",
    form: {
      id: "",
      url: "",
      enabled: false,
      enforce: false,
      interval: 14400,
      max_age: 86400,
    },
  }),
  computed: {
    columns() {
      return [
        "feeds.id",
        "feeds.mode",
        "feeds.status",
        "feeds.count",
        "feeds.lastSuccess",
        "feeds.expires",
        "feeds.actions",
      ].map((k) => this.$t(k));
    },
  },
  created() {
    this.clock = setInterval(() => {
      if (!this.disposed) this.now = Date.now();
    }, 1000);
    this.load();
  },
  beforeDestroy() {
    this.disposed = true;
    clearInterval(this.clock);
    this.clock = null;
    this.request++;
  },
  methods: {
    runtimeState(runtime) {
      if (runtime && runtime.error) return this.$t("feeds.failed");
      const checked =
        runtime &&
        (typeof runtime.checked_at === "number"
          ? runtime.checked_at * 1000
          : Date.parse(runtime.checked_at));
      const age = this.now - checked;
      if (
        !Number.isFinite(checked) ||
        age < 0 ||
        age > 300000 ||
        runtime.state !== "applied"
      )
        return this.$t("feeds.unknown");
      return this.$t("feeds.applied");
    },
    when(value) {
      if (!value) return this.$t("feeds.unknown");
      const d = new Date(typeof value === "number" ? value * 1000 : value);
      return Number.isNaN(d.getTime())
        ? this.$t("feeds.unknown")
        : d.toLocaleString();
    },
    mode(feed) {
      if (feed.enabled !== true) return this.$t("feeds.disabled");
      return this.$t(
        feed.enforce === true ? "feeds.enforceRequested" : "feeds.dryRun"
      );
    },
    feedState(feed) {
      if (feed.enabled !== true) return this.$t("feeds.disabled");
      if (feed.error) return this.$t("feeds.failed");
      if (feed.stale === true) return this.$t("feeds.stale");
      if (!feed.last_success || !feed.expires_at || feed.stale !== false)
        return this.$t("feeds.unknown");
      const expiry =
        typeof feed.expires_at === "number"
          ? feed.expires_at * 1000
          : Date.parse(feed.expires_at);
      if (!Number.isFinite(expiry)) return this.$t("feeds.unknown");
      return this.$t(expiry <= this.now ? "feeds.expired" : "feeds.current");
    },
    reset() {
      this.editing = false;
      this.form = {
        id: "",
        url: "",
        enabled: false,
        enforce: false,
        interval: 14400,
        max_age: 86400,
      };
    },
    edit(feed) {
      this.editing = true;
      this.form = {
        id: feed.id,
        url: feed.url,
        enabled: feed.enabled === true,
        enforce: feed.enforce === true,
        interval: feed.interval,
        max_age: feed.max_age,
      };
    },
    valid() {
      try {
        const u = new URL(this.form.url);
        return (
          /^[a-z][a-z0-9_-]{0,31}$/.test(this.form.id) &&
          u.protocol === "https:" &&
          !u.username &&
          !u.password &&
          !u.search &&
          !u.hash &&
          (!u.port || u.port === "443") &&
          Number.isInteger(Number(this.form.interval)) &&
          Number(this.form.interval) >= 300 &&
          Number.isInteger(Number(this.form.max_age)) &&
          Number(this.form.max_age) >= Number(this.form.interval) &&
          Number(this.form.max_age) <= 604800
        );
      } catch (_) {
        return false;
      }
    },
    async load() {
      const request = ++this.request;
      this.busy = true;
      try {
        this.error = "";
        const result = await this.task("list-feeds", {});
        if (this.disposed || request !== this.request) return;
        this.now = Date.now();
        this.feeds = result.feeds || [];
        this.runtime = result.runtime || {};
      } catch (e) {
        if (!this.disposed && request === this.request) {
          this.feeds = [];
          this.runtime = {};
          this.error = this.$t("feeds.requestFailed");
        }
      } finally {
        if (!this.disposed && request === this.request) this.busy = false;
      }
    },
    async mutate(action, data) {
      if (this.busy || this.disposed) return;
      ++this.request;
      this.busy = true;
      this.error = "";
      try {
        await this.task(action, data);
        if (this.disposed) return;
        if (action === "configure-feed") this.reset();
        if (action === "remove-feed" && this.form.id === data.id) this.reset();
        await this.load();
      } catch (e) {
        if (!this.disposed) this.error = this.$t("feeds.requestFailed");
      } finally {
        if (!this.disposed) this.busy = false;
      }
    },
    async save() {
      if (!this.valid()) {
        this.error = this.$t("feeds.invalid");
        return;
      }
      const f = this.form;
      await this.mutate("configure-feed", {
        id: f.id,
        url: f.url,
        enabled: f.enabled === true,
        enforce: f.enforce === true,
        interval: Number(f.interval),
        max_age: Number(f.max_age),
      });
    },
    async refresh(id) {
      await this.mutate("refresh-feed", { id });
    },
    async remove(id) {
      this.toRemove = "";
      await this.mutate("remove-feed", { id });
    },
  },
};
</script>
