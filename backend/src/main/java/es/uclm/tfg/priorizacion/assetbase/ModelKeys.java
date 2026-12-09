package es.uclm.tfg.priorizacion.assetbase;

import java.util.List;

/**
 * Candidate NVD product names for a linuxhw model, most specific first. model: names that keep the whole model, its
 * generation included ("thinkpad_x1_carbon_7th_gen"); family: the name without its generation
 * ("thinkpad_x1_carbon"), to try only when NVD has none of the model names.
 */
public record ModelKeys(List<String> model, List<String> family) {
}
