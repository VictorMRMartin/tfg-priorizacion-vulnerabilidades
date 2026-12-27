package es.uclm.tfg.priorizacion.web;

import java.time.LocalDate;
import java.util.Arrays;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

import es.uclm.tfg.priorizacion.ranking.Bod2604Deadline;
import es.uclm.tfg.priorizacion.ranking.ReciprocalRankFusion;
import es.uclm.tfg.priorizacion.web.DashboardView.Column;
import es.uclm.tfg.priorizacion.web.DashboardView.CombinedRow;
import es.uclm.tfg.priorizacion.web.DashboardView.Indicators;
import es.uclm.tfg.priorizacion.web.RankingQuery.Rankings;

/**
 * The dashboard of a catalogue (S2-2, RF-36): the six strategies with their parameters by default, worked out once,
 * their first 10 CVEs each and the first 10 of all of them combined by reciprocal rank fusion.
 */
@Service
@Transactional(readOnly = true)
public class DashboardQuery {

	/** S1 (gravedad, CVSS), S2 (CVSS × EPSS), S3 (riesgo MARISMA), S4 (SSVC), S5 (BOD 26-04) and S6 (solo EPSS). */
	static final List<String> STRATEGIES = List.of("S1", "S2", "S3", "S4", "S5", "S6");

	/** How many CVEs each column and the combined order show. */
	static final int TOP = 10;

	private final RankingQuery rankingQuery;

	public DashboardQuery(RankingQuery rankingQuery) {
		this.rankingQuery = rankingQuery;
	}

	/**
	 * @param date        T; the reference date of the catalogue if null
	 * @param targetLevel the MARISMA risk level to compare with (RF-30)
	 * @throws ResponseStatusException 404 if the catalogue does not exist, 400 if the target level is not 1 to 10
	 */
	public DashboardView dashboard(String scenarioCode, LocalDate date, int targetLevel) {
		if (targetLevel < 1 || targetLevel > 10) {
			throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "The target level must be from 1 to 10");
		}
		Rankings rankings = rankingQuery.rankings(scenarioCode, STRATEGIES, date, S3Parameters.defaults());
		Map<String, RankingView> views = rankings.views().stream()
				.collect(Collectors.toMap(RankingView::strategy, Function.identity()));

		List<Column> columns = rankings.views().stream()
				.map(view -> new Column(view.strategy(), view.strategyName(),
						view.cves().stream().filter(row -> !row.noData()).limit(TOP).toList()))
				.toList();

		// Every view has every CVE, with the same CVSS, EPSS, KEV and services
		Map<String, RankingView.Row> rowOf = rankings.views().getFirst().cves().stream()
				.collect(Collectors.toMap(RankingView.Row::cve, Function.identity()));
		List<CombinedRow> combined = ReciprocalRankFusion.of(rankings.orders(), rankings.candidates(), TOP).stream()
				.limit(TOP)
				.map(fused -> {
					RankingView.Row row = rowOf.get(fused.cveId());
					return new CombinedRow(fused.position(), fused.cveId(), fused.score(), fused.inTop(),
							positions(fused.cveId(), rankings.views()), row.cvss(), row.epss(), row.inKevSince(),
							row.services());
				})
				.toList();

		return new DashboardView(scenarioCode, rankings.referenceDate(), targetLevel,
				indicators(rankings, views.get("S3"), views.get("S5"), targetLevel), columns, combined);
	}

	private static Indicators indicators(Rankings rankings, RankingView s3, RankingView s5, int targetLevel) {
		int inKev = (int) rankings.candidates().stream()
				.filter(c -> c.exploitation().inKevOn(rankings.referenceDate()))
				.count();
		int aboveTarget = (int) s3.cves().stream().filter(row -> row.level() != null && row.level() > targetLevel)
				.count();
		Optional<Bod2604Deadline> shortest = s5.cves().stream()
				.map(row -> deadline(row.label()))
				.flatMap(Optional::stream)
				.max(Comparator.naturalOrder());
		int withShortest = shortest.map(d -> (int) s5.cves().stream().filter(row -> d.label().equals(row.label()))
				.count()).orElse(0);
		return new Indicators(rankings.candidates().size(), inKev, aboveTarget,
				shortest.map(Bod2604Deadline::label).orElse(null), withShortest);
	}

	/** The deadline S5 wrote as this label; empty for a CVE it could not score. */
	private static Optional<Bod2604Deadline> deadline(String label) {
		return Arrays.stream(Bod2604Deadline.values()).filter(d -> d.label().equals(label)).findFirst();
	}

	/** Its position in each strategy that scores it, from S1 to S6. */
	private static Map<String, Integer> positions(String cve, List<RankingView> views) {
		Map<String, Integer> positions = new LinkedHashMap<>();
		for (RankingView view : views) {
			view.cves().stream().filter(row -> row.cve().equals(cve) && !row.noData()).findFirst()
					.ifPresent(row -> positions.put(view.strategy(), row.position()));
		}
		return positions;
	}

}
