package es.uclm.tfg.priorizacion.resolution;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

public interface ResolutionChangeRepository extends JpaRepository<ResolutionChange, Long> {

	/** The history of a catalogue, the oldest change first. */
	List<ResolutionChange> findByScenarioCodeOrderById(String scenarioCode);

}
