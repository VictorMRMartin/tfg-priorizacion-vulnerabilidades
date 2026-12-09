package es.uclm.tfg.priorizacion.assetbase;

import java.time.LocalDate;

/**
 * A release cycle of a product ("17" of PostgreSQL): when it came out, when its support ends (null if unknown),
 * whether it was out of support the day the file was retrieved (null if the file doesn't say: some releases are out
 * of support with no known end date) and its latest version (null if endoflife.date doesn't track it).
 */
public record SoftwareRelease(String name, LocalDate releaseDate, LocalDate eolFrom, Boolean eol, String latest,
		LocalDate latestDate) {
}
