package es.uclm.tfg.priorizacion.scenario;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

class ComponentSetTest {

	private static Component component(String code, Long id) {
		Component component = new Component(code, code, "cpe:2.3:a:apache:http_server:2.4.58:*:*:*:*:*:*:*", "2.4.58",
				"test");
		ReflectionTestUtils.setField(component, "id", id);
		return component;
	}

	@Test
	void aSavedComponentIsFoundByItsIdAsWithEquals() {
		Component apache = component("C0001", 7L);
		Component sameRowLoadedAgain = component("C0001", 7L);

		ComponentSet set = new ComponentSet(List.of(apache));

		assertThat(set.contains(sameRowLoadedAgain)).isTrue();
		assertThat(set.add(sameRowLoadedAgain)).isFalse();
		assertThat(set.contains(component("C0002", 8L))).isFalse();
		assertThat(set.size()).isEqualTo(1);
	}

	@Test
	void aComponentNotSavedYetIsOnlyItself() {
		Component apache = component("C0001", null);
		Component another = component("C0001", null);

		ComponentSet set = new ComponentSet(List.of(apache));

		assertThat(set.contains(apache)).isTrue();
		assertThat(set.contains(another)).isFalse();
	}

	@Test
	void allComponentsGivesEveryLayerOnceInOrder() {
		Component server = component("C0001", 1L);
		Component ubuntu = component("C0002", 2L);
		Component apache = component("C0003", 3L);
		Component php = component("C0004", 4L);
		ubuntu.runOn(server);
		apache.runOn(ubuntu);
		php.runOn(ubuntu);
		BusinessService web = new BusinessService("S01", "Web", MageritLevel.HIGH, MageritLevel.HIGH, MageritLevel.HIGH,
				Exposure.DMZ);
		web.addComponent(apache);
		web.addComponent(php);

		assertThat(web.allComponents()).containsExactly(apache, ubuntu, server, php);
	}

}
