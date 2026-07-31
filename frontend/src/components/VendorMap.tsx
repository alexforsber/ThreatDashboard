import "leaflet/dist/leaflet.css";
import { useEffect, useState } from "react";
import { CircleMarker, MapContainer, Popup, TileLayer } from "react-leaflet";
import { fetchVendorGeo, type VendorGeoPoint } from "../lib/api";
import { riskColor } from "../lib/theme";

function radiusFor(count: number, maxCount: number): number {
  const min = 6;
  const max = 32;
  if (maxCount <= 0) return min;
  return min + (max - min) * Math.sqrt(count / maxCount);
}

export default function VendorMap() {
  const [points, setPoints] = useState<VendorGeoPoint[] | null>(null);

  useEffect(() => {
    fetchVendorGeo()
      .then(setPoints)
      .catch(() => setPoints([]));
  }, []);

  const maxCount = points?.length ? Math.max(...points.map((p) => p.cve_count)) : 0;

  return (
    <div className="rounded border border-line bg-panel p-4">
      <p className="text-xs uppercase tracking-widest text-gray-500">
        Vendor Origin of Tracked CVEs
      </p>
      <p className="mt-0.5 text-xs text-gray-600">
        Bubble = vendor HQ country, sized by CVE count. Not attack location or live activity —
        NVD/KEV/EPSS carry no geographic attack data.
      </p>
      <div className="mt-3 h-72 overflow-hidden rounded">
        {!points ? (
          <div className="h-full w-full animate-pulse bg-line/30" />
        ) : (
          <MapContainer
            center={[20, 10]}
            zoom={2}
            minZoom={1.5}
            scrollWheelZoom={false}
            worldCopyJump
            style={{ height: "100%", width: "100%", background: "#0d1117" }}
          >
            <TileLayer
              url="https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png"
              attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a> contributors &copy; <a href="https://carto.com/attributions">CARTO</a>'
            />
            {points.map((p) => (
              <CircleMarker
                key={p.country}
                center={[p.lat, p.lon]}
                radius={radiusFor(p.cve_count, maxCount)}
                pathOptions={{
                  color: riskColor(p.avg_risk_score),
                  fillColor: riskColor(p.avg_risk_score),
                  fillOpacity: 0.45,
                  weight: 1.5,
                }}
              >
                <Popup>
                  <div className="text-sm">
                    <p className="font-semibold">{p.country}</p>
                    <p>{p.cve_count} tracked CVEs</p>
                    <p>Avg risk score: {p.avg_risk_score.toFixed(0)}</p>
                  </div>
                </Popup>
              </CircleMarker>
            ))}
          </MapContainer>
        )}
      </div>
    </div>
  );
}
