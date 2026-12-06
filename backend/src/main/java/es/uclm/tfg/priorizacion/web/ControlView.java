package es.uclm.tfg.priorizacion.web;

import java.util.List;

import es.uclm.tfg.priorizacion.control.Control;
import es.uclm.tfg.priorizacion.control.Threat;

/** One row of the control x threat matrix (S1-7): the threats a control slows down and when it counts. */
public record ControlView(
		Control control,
		String code,
		String label,
		List<ThreatView> threats,
		String onlyWhen) {

	/** A MAGERIT threat: its code (A.11) and its name. */
	public record ThreatView(Threat threat, String code, String label) {
	}

	static ControlView of(Control control) {
		return new ControlView(control, control.getCode(), control.getLabel(),
				control.getThreats().stream().map(t -> new ThreatView(t, t.getCode(), t.getLabel())).toList(),
				control.getOnlyWhen());
	}

}
