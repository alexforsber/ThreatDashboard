import { useEffect, useRef, useState } from "react";
import Globe, { type GlobeMethods } from "react-globe.gl";
import { fetchVendorGeo, type VendorGeoPoint } from "../lib/api";
import { riskColor } from "../lib/theme";

// earth-dark.jpg renders visible landmass/country shapes against a dark
// ocean — earth-night.jpg (city lights only) left continents nearly
// invisible wherever there wasn't a bright city to see.
const EARTH_TEXTURE = "https://unpkg.com/three-globe/example/img/earth-dark.jpg";
const EARTH_BUMP_TEXTURE = "https://unpkg.com/three-globe/example/img/earth-topology.png";

function radiusFor(count: number, maxCount: number): number {
  const min = 0.35;
  const max = 2.2;
  if (maxCount <= 0) return min;
  return min + (max - min) * Math.sqrt(count / maxCount);
}

function pointLabel(point: object): string {
  const p = point as VendorGeoPoint;
  return `
    <div style="font-family: ui-monospace, monospace; font-size: 12px; line-height: 1.5;
      background: #161b22; border: 1px solid #232a33; padding: 6px 9px; border-radius: 4px;
      color: #e5e7eb; box-shadow: 0 4px 12px rgba(0,0,0,0.4);">
      <strong>${p.country}</strong><br/>
      ${p.cve_count} tracked CVEs<br/>
      Avg risk score: ${p.avg_risk_score.toFixed(0)}
    </div>
  `;
}

export default function VendorMap() {
  const [points, setPoints] = useState<VendorGeoPoint[] | null>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [size, setSize] = useState({ width: 0, height: 0 });
  const wrapperRef = useRef<HTMLDivElement>(null);
  const globeRef = useRef<GlobeMethods | undefined>(undefined);
  const lightsBoostedRef = useRef(false);

  useEffect(() => {
    fetchVendorGeo()
      .then(setPoints)
      .catch(() => setPoints([]));
  }, []);

  useEffect(() => {
    const el = wrapperRef.current;
    if (!el) return;

    const updateSize = () => setSize({ width: el.clientWidth, height: el.clientHeight });
    updateSize(); // measure synchronously so we don't wait on a resize event that may never fire

    // The first measurement can land a frame before sibling content (the
    // Top Threats list above) finishes settling the page's final layout,
    // which would leave the canvas permanently too narrow — nothing after
    // mount ever resizes this container again, so ResizeObserver alone
    // wouldn't catch that. Re-measure once more after layout has painted.
    const raf = requestAnimationFrame(() => requestAnimationFrame(updateSize));

    const observer = new ResizeObserver(updateSize);
    observer.observe(el);
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
    };
  }, []);

  useEffect(() => {
    const onFullscreenChange = () => setIsFullscreen(document.fullscreenElement === wrapperRef.current);
    document.addEventListener("fullscreenchange", onFullscreenChange);
    return () => document.removeEventListener("fullscreenchange", onFullscreenChange);
  }, []);

  useEffect(() => {
    // Belt-and-suspenders on top of the width/height props: drive the
    // actual THREE.WebGLRenderer/PerspectiveCamera directly whenever our
    // measured size changes, instead of trusting that passing width/height
    // as props alone keeps react-globe.gl's internal renderer in sync.
    // (CSS-forcing the canvas to 100% turned out to fight this instead of
    // fixing it — it stretches the already-wrong-resolution image rather
    // than making the renderer actually redraw at the right size.)
    const globe = globeRef.current;
    if (!globe || size.width === 0 || size.height === 0) return;
    const renderer = globe.renderer();
    const camera = globe.camera();
    renderer.setSize(size.width, size.height);
    camera.aspect = size.width / size.height;
    camera.updateProjectionMatrix();
  }, [size.width, size.height]);

  useEffect(() => {
    const controls = globeRef.current?.controls();
    if (!controls) return;
    controls.autoRotate = true;
    controls.autoRotateSpeed = 0.5;
    // three-globe's sphere has a fixed radius of 100 units. Without a floor,
    // zooming in dollies the camera past that surface and the globe grows
    // larger than the canvas, so it visually "cuts off" at the container's
    // edges instead of ever filling it cleanly. Capping how close the
    // camera can get keeps the globe fully inside its own window at any
    // zoom level; capping how far it can go keeps it from shrinking to a
    // speck.
    controls.minDistance = 160;
    controls.maxDistance = 400;

    // `bounds`/`boundsOptions` aren't real props on <Globe> — passing them
    // silently did nothing, leaving the camera at react-globe.gl's default
    // (small, off-center) framing. pointOfView() is the actual API for
    // setting camera position; altitude is in globe-radii above the
    // surface, so 1.6 sits comfortably between our minDistance (0.6) and
    // maxDistance (3.0) floor/ceiling while filling the frame.
    globeRef.current?.pointOfView({ lat: 15, lng: 20, altitude: 1.6 }, 0);
  }, [points]);

  useEffect(() => {
    const scene = globeRef.current?.scene();
    if (!scene || lightsBoostedRef.current) return;

    // Brighten react-globe.gl's own default lights in place — instantiating
    // new THREE.Light objects here risks a second, incompatible copy of
    // three.js alongside the one bundled inside react-globe.gl, which can
    // break the whole scene. Mutating the existing lights' intensity avoids
    // creating any cross-instance objects entirely.
    let boostedAny = false;
    scene.traverse((obj: { isLight?: boolean; intensity?: number }) => {
      if (obj.isLight && typeof obj.intensity === "number") {
        obj.intensity *= 1.6;
        boostedAny = true;
      }
    });
    if (boostedAny) lightsBoostedRef.current = true;
  }, [points, size.width]);

  const toggleFullscreen = () => {
    if (document.fullscreenElement) {
      document.exitFullscreen();
    } else {
      wrapperRef.current?.requestFullscreen();
    }
  };

  const maxCount = points?.length ? Math.max(...points.map((p) => p.cve_count)) : 0;

  return (
    <div className="flex flex-col">
      <div
        ref={wrapperRef}
        className={
          isFullscreen
            ? "relative h-screen w-screen overflow-hidden bg-surface"
            : "relative h-[48rem] overflow-hidden rounded"
        }
      >
        <button
          onClick={toggleFullscreen}
          className="absolute right-2 top-2 z-[1000] rounded border border-line bg-panel/90 px-2 py-1 text-xs text-gray-300 shadow hover:bg-panel hover:text-gray-100"
        >
          {isFullscreen ? "Exit full screen" : "Full screen ⤢"}
        </button>
        {!points ? (
          <div className="h-full w-full animate-pulse bg-line/30" />
        ) : (
          size.width > 0 && (
            <Globe
              ref={globeRef}
              width={size.width}
              height={size.height}
              backgroundColor="rgba(0,0,0,0)"
              globeImageUrl={EARTH_TEXTURE}
              bumpImageUrl={EARTH_BUMP_TEXTURE}
              atmosphereColor="#3fb68b"
              atmosphereAltitude={0.2}
              pointsData={points}
              pointLat="lat"
              pointLng="lon"
              pointColor={(d) => riskColor((d as VendorGeoPoint).avg_risk_score)}
              pointRadius={(d) => radiusFor((d as VendorGeoPoint).cve_count, maxCount)}
              pointAltitude={(d) => 0.01 + ((d as VendorGeoPoint).avg_risk_score / 100) * 0.06}
              pointLabel={pointLabel}
              pointsMerge={false}
            />
          )
        )}
      </div>
      <p className="mt-2 text-[11px] text-gray-600">
        Bubble = vendor HQ country, sized by CVE count, height/color = average risk. Not attack
        location or live activity — NVD/KEV/EPSS carry no geographic attack data.
      </p>
    </div>
  );
}
