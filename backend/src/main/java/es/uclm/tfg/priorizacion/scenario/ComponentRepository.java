package es.uclm.tfg.priorizacion.scenario;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

public interface ComponentRepository extends JpaRepository<Component, Long> {

	List<Component> findByScenarioCodeOrderByCode(String scenarioCode);

}
