<template>
  <cv-grid fullWidth>
    <cv-row
      ><cv-column class="page-title"
        ><h2>{{ $t("diagnosis.title") }}</h2></cv-column
      ></cv-row
    >
    <cv-row
      ><cv-column>
        <p class="mg-bottom-md">{{ $t("diagnosis.help") }}</p>
        <NsInlineNotification
          v-if="error"
          kind="error"
          :title="$t('c.error')"
          :description="error"
          :showCloseButton="false"
        />
        <cv-tile light class="mg-bottom-lg">
          <cv-form @submit.prevent="inspect">
            <cv-text-input
              v-model="address"
              :label="$t('diagnosis.address')"
              :helper-text="$t('diagnosis.addressHelp')"
              :disabled="busy"
              class="mg-bottom-md"
              @input="clearResult"
            />
            <NsButton
              type="button"
              :disabled="busy || !address.trim()"
              @click="inspect"
              >{{ $t("diagnosis.inspect") }}</NsButton
            >
          </cv-form>
        </cv-tile>
        <template v-if="result">
          <h4 class="mg-bottom-md">{{ result.address }}</h4>
          <p>
            {{ $t("diagnosis.allowlisted") }}:
            {{ claimState(result.allowlisted) }}
          </p>
          <p>
            {{ $t("diagnosis.bouncer") }}: {{ enforcementState }} ·
            {{ $t("feeds.checked") }}:
            {{ when(result.enforcement && result.enforcement.checked_at) }}
          </p>
          <p>
            {{ $t("feeds.runtime") }}: {{ feedEnforcementState }} ·
            {{ $t("feeds.checked") }}:
            {{
              when(
                result.feed_enforcement && result.feed_enforcement.checked_at
              )
            }}
          </p>
          <p class="mg-bottom-md">{{ $t("diagnosis.enforcementHelp") }}</p>
          <NsInlineNotification
            v-if="result.warnings && result.warnings.length"
            kind="warning"
            :title="$t('diagnosis.incomplete')"
            :description="$t('diagnosis.warningHelp')"
            :showCloseButton="false"
          />
          <cv-number-input
            v-model="duration"
            :label="$t('diagnosis.duration')"
            :min="1"
            :max="86400"
            :disabled="busy"
            class="mg-bottom-md"
          />
          <p class="mg-bottom-md">{{ $t("diagnosis.suppressHelp") }}</p>
          <cv-tile v-if="!result.claims || !result.claims.length" light
            ><NsEmptyState :title="$t('diagnosis.noClaims')"
          /></cv-tile>
          <cv-data-table v-else :columns="columns">
            <template slot="data"
              ><cv-data-table-row
                v-for="(claim, index) in result.claims"
                :key="index"
                :value="String(index)"
              >
                <cv-data-table-cell
                  >{{ claim.source || $t("feeds.unknown") }}
                  <p>{{ claim.origin }}</p></cv-data-table-cell
                >
                <cv-data-table-cell
                  >{{ claim.kind }}
                  <p>{{ claim.scenario }}</p></cv-data-table-cell
                >
                <cv-data-table-cell
                  >{{ claim.scope }}: {{ claim.value }}</cv-data-table-cell
                >
                <cv-data-table-cell>{{
                  when(claim.expires_at)
                }}</cv-data-table-cell>
                <cv-data-table-cell>{{
                  claimState(claim.effective)
                }}</cv-data-table-cell>
                <cv-data-table-cell>{{
                  claimState(claim.suppressed)
                }}</cv-data-table-cell>
                <cv-data-table-cell
                  ><NsButton
                    v-if="canSuppress(claim)"
                    type="button"
                    kind="secondary"
                    size="small"
                    :disabled="busy"
                    @click="suppress(claim)"
                    >{{ $t("diagnosis.suppress") }}</NsButton
                  ></cv-data-table-cell
                >
              </cv-data-table-row></template
            >
          </cv-data-table>
        </template>
      </cv-column></cv-row
    >
  </cv-grid>
</template>
<script>
import task from "../task";
export default {
  name: "Diagnosis",
  mixins: [task],
  data: () => ({
    disposed: false,
    now: Date.now(),
    clock: null,
    request: 0,
    busy: false,
    error: "",
    address: "",
    result: null,
    resultInput: "",
    duration: 3600,
  }),
  computed: {
    columns() {
      return [
        "diagnosis.source",
        "c.reason",
        "diagnosis.match",
        "feeds.expires",
        "diagnosis.effective",
        "diagnosis.suppressed",
        "feeds.actions",
      ].map((k) => this.$t(k));
    },
    enforcementState() {
      return this.readbackState(this.result && this.result.enforcement, false);
    },
    feedEnforcementState() {
      return this.readbackState(
        this.result && this.result.feed_enforcement,
        true
      );
    },
  },
  created() {
    this.clock = setInterval(() => {
      if (!this.disposed) this.now = Date.now();
    }, 1000);
  },
  beforeDestroy() {
    this.disposed = true;
    clearInterval(this.clock);
    this.clock = null;
    this.request++;
    this.result = null;
  },
  methods: {
    readbackState(e, feed) {
      if (e && e.error) return this.$t("feeds.failed");
      const checked =
        e &&
        (typeof e.checked_at === "number"
          ? e.checked_at * 1000
          : Date.parse(e.checked_at));
      const age = this.now - checked;
      if (!Number.isFinite(checked) || age < 0 || age > 300000)
        return this.$t("feeds.unknown");
      const key = feed
        ? e.state === "applied" && "feeds.applied"
        : {
            present: "diagnosis.present",
            not_observed: "diagnosis.notObserved",
          }[e.state];
      return this.$t(key || "feeds.unknown");
    },
    claimState(value) {
      return this.$t(
        value === true
          ? "diagnosis.yes"
          : value === false
          ? "diagnosis.no"
          : "feeds.unknown"
      );
    },
    when(value) {
      if (!value) return this.$t("feeds.unknown");
      const d = new Date(typeof value === "number" ? value * 1000 : value);
      return Number.isNaN(d.getTime())
        ? this.$t("feeds.unknown")
        : d.toLocaleString();
    },
    clearResult() {
      this.request++;
      this.result = null;
      this.busy = false;
      this.error = "";
    },
    canSuppress(claim) {
      return (
        claim.kind === "feed" &&
        typeof claim.source === "string" &&
        /^[a-z][a-z0-9_-]{0,31}$/.test(claim.source) &&
        claim.suppressed !== true
      );
    },
    async inspect() {
      if (this.disposed || !this.address.trim()) return;
      const address = this.address.trim();
      const request = ++this.request;
      this.result = null;
      this.error = "";
      this.busy = true;
      try {
        const result = await this.task("inspect-address", { address });
        if (
          this.disposed ||
          request !== this.request ||
          this.address.trim() !== address
        )
          return;
        this.now = Date.now();
        this.result = result;
        this.resultInput = address;
      } catch (e) {
        if (!this.disposed && request === this.request)
          this.error = this.$t("feeds.requestFailed");
      } finally {
        if (!this.disposed && request === this.request) this.busy = false;
      }
    },
    async suppress(claim) {
      const duration = Number(this.duration);
      if (
        this.busy ||
        this.disposed ||
        !this.result ||
        !this.canSuppress(claim)
      )
        return;
      if (!Number.isInteger(duration) || duration < 1 || duration > 86400) {
        this.error = this.$t("diagnosis.invalidDuration");
        return;
      }
      const address = this.result.address;
      if (this.address.trim() !== this.resultInput) return;
      this.busy = true;
      this.error = "";
      const request = ++this.request;
      try {
        await this.task("suppress-feed", {
          id: claim.source,
          address,
          duration,
        });
        if (this.disposed || request !== this.request) return;
        await this.inspect();
      } catch (e) {
        if (!this.disposed && request === this.request) {
          this.result = null;
          this.error = this.$t("feeds.requestFailed");
        }
      } finally {
        if (!this.disposed && request === this.request) this.busy = false;
      }
    },
  },
};
</script>
