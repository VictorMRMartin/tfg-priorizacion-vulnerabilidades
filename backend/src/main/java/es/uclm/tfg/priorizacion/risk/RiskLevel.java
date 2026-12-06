package es.uclm.tfg.priorizacion.risk;

/**
 * The ten risk levels of the MARISMA metrics (S1-8): a risk y from 1 to 500 is at level x = log y / log a, with
 * a = 500^(1/10), rounded up, so level n goes up to a^n.
 */
public final class RiskLevel {

	private static final double LOG_A = Math.log(500) / 10;

	private RiskLevel() {
	}

	/** From the raw risk, 0-500, to 1-500 in a straight line (decision 4): no risk below 1, and no new ties. */
	public static double rescale(double raw) {
		return 1 + raw * 499 / 500;
	}

	public static int of(double risk) {
		int level = (int) Math.ceil(Math.log(risk) / LOG_A);
		return Math.min(10, Math.max(1, level));
	}

}
