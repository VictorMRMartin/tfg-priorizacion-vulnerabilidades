package es.uclm.tfg.priorizacion.scenario;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

public interface ScenarioRepository extends JpaRepository<Scenario, Long> {

	Optional<Scenario> findByCode(String code);

}
