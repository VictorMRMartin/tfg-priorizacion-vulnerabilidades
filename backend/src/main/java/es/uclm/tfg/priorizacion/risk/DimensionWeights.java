package es.uclm.tfg.priorizacion.risk;

/** The weight of confidentiality, integrity and availability in the weighted sum of D8 (a panel parameter). */
public record DimensionWeights(double confidentiality, double integrity, double availability) {

	public static final DimensionWeights EQUAL = new DimensionWeights(1, 1, 1);

}
