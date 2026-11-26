package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import es.uclm.tfg.priorizacion.scenario.Asset;
import es.uclm.tfg.priorizacion.scenario.AssetRepository;
import es.uclm.tfg.priorizacion.vulnerability.Cve;
import es.uclm.tfg.priorizacion.vulnerability.EpssScore;
import es.uclm.tfg.priorizacion.vulnerability.EpssScoreRepository;
import es.uclm.tfg.priorizacion.vulnerability.Finding;
import es.uclm.tfg.priorizacion.vulnerability.FindingRepository;
import es.uclm.tfg.priorizacion.vulnerability.KevEntry;
import es.uclm.tfg.priorizacion.vulnerability.KevEntryRepository;

/**
 * Reads what the proof of concept saved, for the frontend. Read-only transaction: the entities' lazy links
 * (finding -> asset -> scenario) can be followed while the views are built.
 */
@Service
@Transactional(readOnly = true)
public class SourcesQuery {

	private final AssetRepository assetRepository;
	private final FindingRepository findingRepository;
	private final EpssScoreRepository epssScoreRepository;
	private final KevEntryRepository kevEntryRepository;

	public SourcesQuery(AssetRepository assetRepository, FindingRepository findingRepository,
			EpssScoreRepository epssScoreRepository, KevEntryRepository kevEntryRepository) {
		this.assetRepository = assetRepository;
		this.findingRepository = findingRepository;
		this.epssScoreRepository = epssScoreRepository;
		this.kevEntryRepository = kevEntryRepository;
	}

	public List<AssetView> assets() {
		Map<Long, Long> cvesByAsset = findingRepository.findAll().stream()
				.collect(Collectors.groupingBy(f -> f.getAsset().getId(), Collectors.counting()));
		return assetRepository.findAll().stream()
				.sorted(Comparator.comparing((Asset a) -> a.getScenario().getCode()).thenComparing(Asset::getCode))
				.map(a -> assetView(a, cvesByAsset.getOrDefault(a.getId(), 0L)))
				.toList();
	}

	public List<FindingView> findings() {
		return findingRepository.findAll().stream()
				.map(this::findingView)
				.sorted(Comparator.comparing(FindingView::scenario).thenComparing(FindingView::asset)
						.thenComparing(FindingView::cve))
				.toList();
	}

	private static AssetView assetView(Asset asset, long cves) {
		// cpe:2.3:a:apache:http_server:2.4.58:*:... -> vendor apache, product http_server, version 2.4.58
		String[] cpe = asset.getCpe().split(":");
		return new AssetView(asset.getScenario().getCode(), asset.getScenario().getReferenceDate(), asset.getCode(),
				asset.getBusinessFunction(), part(cpe, 3), part(cpe, 4), part(cpe, 5), asset.getCpe(),
				asset.getExposure(), asset.getCriticality(), cves);
	}

	private FindingView findingView(Finding finding) {
		Asset asset = finding.getAsset();
		Cve cve = finding.getCve();
		LocalDate t = asset.getScenario().getReferenceDate();
		EpssScore epss = epssScoreRepository.findById(new EpssScore.Key(cve.getId(), t)).orElse(null);
		KevEntry kev = kevEntryRepository.findById(cve.getId()).orElse(null);
		LocalDate kevDate = kev == null ? null : kev.getDateAdded();
		return new FindingView(asset.getScenario().getCode(), asset.getCode(), cve.getId(),
				LocalDate.ofInstant(cve.getPublished(), ZoneOffset.UTC), cve.getCvssScore(), cve.getCvssSource(),
				epss == null ? null : epss.getEpss(), epss == null ? null : epss.getPercentile(),
				kevDate, kevDate != null && !kevDate.isAfter(t));
	}

	private static String part(String[] cpe, int index) {
		return index < cpe.length ? cpe[index] : null;
	}

}
