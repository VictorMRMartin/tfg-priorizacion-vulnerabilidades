package es.uclm.tfg.priorizacion.risk;

/** How the impact of a CVE on C, I and A becomes one number (D8). */
public enum Aggregation {

	/** The dimension the CVE damages most, as in the formula of the MARISMA metrics. The default. */
	MAX,

	/** The weighted sum of the three, divided by the sum of the weights (MARISMA-IoT). A panel option. */
	WEIGHTED_SUM

}
