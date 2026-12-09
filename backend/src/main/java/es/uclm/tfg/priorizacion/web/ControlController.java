package es.uclm.tfg.priorizacion.web;

import java.util.Arrays;
import java.util.List;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import es.uclm.tfg.priorizacion.control.Control;

/** The control x threat matrix of the MVP (S1-7, RF-29), the same for every scenario. Answers JSON. */
@RestController
public class ControlController {

	/** GET /api/controls: each control with the threats it slows down and when it counts. */
	@GetMapping("/api/controls")
	public List<ControlView> controls() {
		return Arrays.stream(Control.values()).map(ControlView::of).toList();
	}

}
