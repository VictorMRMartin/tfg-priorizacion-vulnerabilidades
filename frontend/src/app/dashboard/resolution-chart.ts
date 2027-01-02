import { Component, DestroyRef, ElementRef, computed, inject, input, signal } from '@angular/core';

import { ResolutionChange } from '../shared/resolutions';

const HEIGHT = 160;
const MARGIN = { top: 12, right: 48, bottom: 28, left: 40 };
const MINUTE = 60_000;

interface Point {
  x: number;
  y: number;
  change: ResolutionChange;
}

/**
 * How many CVEs were resolved at each moment (S3-2): a step up when one is resolved, a step down when it is opened
 * again. Pointing at it, or the arrow keys, says which change each step is.
 */
@Component({
  selector: 'app-resolution-chart',
  template: `
    <svg [attr.width]="width()" [attr.height]="height" role="img" tabindex="0"
      [attr.aria-label]="'CVE resueltas a lo largo del tiempo: ahora, ' + now()"
      (pointermove)="point($event)" (pointerleave)="active.set(null)" (blur)="active.set(null)"
      (keydown.arrowLeft)="move(-1, $event)" (keydown.arrowRight)="move(1, $event)">
      @for (t of yTicks(); track t.value) {
        <line class="grid" [attr.x1]="margin.left" [attr.x2]="width() - margin.right" [attr.y1]="t.y" [attr.y2]="t.y" />
        <text class="tick" text-anchor="end" dominant-baseline="middle" [attr.x]="margin.left - 8" [attr.y]="t.y">
          {{ t.value }}</text>
      }
      @for (t of xTicks(); track t.x) {
        <text class="tick" text-anchor="middle" [attr.x]="t.x" [attr.y]="height - 8">{{ t.label }}</text>
      }
      <path class="area" [attr.d]="area()" />
      <path class="line" [attr.d]="line()" />
      <text class="end" dominant-baseline="middle" [attr.x]="width() - margin.right + 8" [attr.y]="endY()">{{ now() }}</text>
      @if (activePoint(); as p) {
        <line class="cross" [attr.x1]="p.x" [attr.x2]="p.x" [attr.y1]="margin.top" [attr.y2]="height - margin.bottom" />
        <circle class="dot" r="5" [attr.cx]="p.x" [attr.cy]="p.y" />
      }
    </svg>
    @if (activePoint(); as p) {
      <div class="tip" [class.left]="p.x > width() / 2" [style.left.px]="p.x">
        <b>{{ p.change.resolvedAfter }} {{ p.change.resolvedAfter === 1 ? 'resuelta' : 'resueltas' }}</b>
        <div>{{ p.change.cve }}, {{ p.change.resolved ? 'resuelta' : 'reabierta' }}</div>
        <div class="muted">{{ moment(p.change.at) }}</div>
      </div>
    }
  `,
  styles: `
    :host { display: block; position: relative; }
    svg { display: block; }
    svg:focus-visible { outline: 2px solid #1f5fa8; border-radius: 4px; }
    .grid { stroke: #e7e7e7; }
    .tick { fill: #666; font-size: 12px; font-variant-numeric: tabular-nums; }
    .end { fill: #222; font-size: 14px; font-weight: 600; }
    .area { fill: var(--resolved); opacity: 0.1; }
    .line { fill: none; stroke: var(--resolved); stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
    .cross { stroke: #8b97a5; }
    .dot { fill: var(--resolved); stroke: #fff; stroke-width: 2; }
    .tip { position: absolute; top: 8px; margin-left: 12px; padding: 6px 10px; border-radius: 6px; background: #fff;
      box-shadow: 0 2px 8px rgb(0 0 0 / 20%); font-size: 13px; white-space: nowrap; pointer-events: none; }
    .tip.left { transform: translateX(-100%); margin-left: -12px; }
  `,
})
export class ResolutionChart {
  /** The latest first, as the API gives them; at least one */
  readonly changes = input.required<ResolutionChange[]>();

  protected readonly height = HEIGHT;
  protected readonly margin = MARGIN;
  protected readonly width = signal(600);
  protected readonly active = signal<number | null>(null);

  protected readonly now = computed(() => this.changes()[0]?.resolvedAfter ?? 0);

  /** From a little before the first change to this moment, five minutes at least */
  private readonly time = computed(() => {
    const first = Date.parse(this.changes().at(-1)?.at ?? '') || Date.now();
    const end = Math.max(Date.now(), first);
    const span = Math.max(end - first, 5 * MINUTE);
    return { start: end - span * 1.04, end };
  });
  private readonly yStep = computed(() => {
    const most = Math.max(1, ...this.changes().map((c) => c.resolvedAfter));
    const rough = most / 4;
    const power = 10 ** Math.floor(Math.log10(rough));
    return Math.max(1, [1, 2, 5, 10].map((m) => m * power).find((step) => step >= rough) ?? 1);
  });
  private readonly yMax = computed(() => {
    const most = Math.max(1, ...this.changes().map((c) => c.resolvedAfter));
    return Math.ceil(most / this.yStep()) * this.yStep();
  });

  /** The oldest first */
  private readonly points = computed<Point[]>(() =>
    this.changes()
      .map((change) => ({ x: this.x(Date.parse(change.at)), y: this.y(change.resolvedAfter), change }))
      .reverse(),
  );
  protected readonly activePoint = computed(() => {
    const index = this.active();
    return index == null ? null : (this.points()[index] ?? null);
  });

  protected readonly line = computed(() => {
    const steps = this.points().map((p) => `H${p.x} V${p.y}`);
    return `M${MARGIN.left} ${this.y(0)} ${steps.join(' ')} H${this.width() - MARGIN.right}`;
  });
  protected readonly area = computed(() => `${this.line()} V${this.y(0)} Z`);
  protected readonly endY = computed(() => this.y(this.now()));

  protected readonly yTicks = computed(() => {
    const ticks: { value: number; y: number }[] = [];
    for (let value = 0; value <= this.yMax(); value += this.yStep()) {
      ticks.push({ value, y: this.y(value) });
    }
    return ticks;
  });
  protected readonly xTicks = computed(() => {
    const { start, end } = this.time();
    const format = new Intl.DateTimeFormat(
      'es-ES',
      end - start < 36 * 60 * MINUTE ? { hour: '2-digit', minute: '2-digit' } : { day: 'numeric', month: 'short' },
    );
    return [0.1, 0.37, 0.63, 0.9].map((share) => {
      const at = start + share * (end - start);
      return { x: this.x(at), label: format.format(at) };
    });
  });

  constructor() {
    const host = inject<ElementRef<HTMLElement>>(ElementRef).nativeElement;
    const observer = new ResizeObserver(([entry]) => this.width.set(Math.max(320, Math.floor(entry.contentRect.width))));
    observer.observe(host);
    inject(DestroyRef).onDestroy(() => observer.disconnect());
  }

  /** Marks the change nearest to the pointer */
  protected point(event: PointerEvent): void {
    const x = event.clientX - (event.currentTarget as Element).getBoundingClientRect().left;
    let nearest: number | null = null;
    this.points().forEach((p, i) => {
      if (nearest == null || Math.abs(p.x - x) <= Math.abs(this.points()[nearest].x - x)) {
        nearest = i;
      }
    });
    this.active.set(nearest);
  }

  protected move(by: number, event: Event): void {
    event.preventDefault();
    const last = this.points().length - 1;
    this.active.update((i) => (i == null ? last : Math.min(last, Math.max(0, i + by))));
  }

  protected moment(at: string): string {
    return new Intl.DateTimeFormat('es-ES', { dateStyle: 'medium', timeStyle: 'short' }).format(new Date(at));
  }

  private x(at: number): number {
    const { start, end } = this.time();
    return MARGIN.left + ((at - start) / (end - start)) * (this.width() - MARGIN.left - MARGIN.right);
  }

  private y(value: number): number {
    return HEIGHT - MARGIN.bottom - (value / this.yMax()) * (HEIGHT - MARGIN.top - MARGIN.bottom);
  }
}
