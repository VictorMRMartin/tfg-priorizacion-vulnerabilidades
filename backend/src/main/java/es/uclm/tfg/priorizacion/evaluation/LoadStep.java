package es.uclm.tfg.priorizacion.evaluation;

/**
 * The steps of generating and loading a catalogue from the web page (S2-1), in order. The page shows each one in
 * Spanish; NVD also says how many components it has asked for.
 */
public enum LoadStep {
	/** Generating the catalogue from the profile and writing escenario.json. */
	GENERATE,
	/** Asking NVD for the CVEs of each component's CPE (the long step: several seconds per request). */
	NVD,
	/** Reading the EPSS of day T. */
	EPSS,
	/** Reading the KEV catalogue. */
	KEV,
	/** Saving the catalogue, its CVEs and its findings in PostgreSQL. */
	SAVE
}
