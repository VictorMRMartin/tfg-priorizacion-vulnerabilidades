package es.uclm.tfg.priorizacion.risk;

/**
 * The risk of S3 (MARISMA risk) of one CVE, found in one component, for one business service.
 *
 * @param cveId the CVE
 * @param componentCode the component it was found in
 * @param serviceCode the service it reaches
 * @param pure the risk without the controls
 * @param residual the risk the controls leave
 */
public record RiskResult(String cveId, String componentCode, String serviceCode, Risk pure, Risk residual) {

	/** One risk value: raw (0-500), rescaled (1-500) and its level (1-10). */
	public record Risk(double raw) {

		public double rescaled() {
			return RiskLevel.rescale(raw);
		}

		public int level() {
			return RiskLevel.of(rescaled());
		}

	}

}
