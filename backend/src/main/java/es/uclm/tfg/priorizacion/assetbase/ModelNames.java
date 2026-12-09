package es.uclm.tfg.priorizacion.assetbase;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns a model name as linuxhw reports it ("ThinkPad T470 W10DG 20JNS5R100") into the product names NVD may use
 * for it ("thinkpad_t470"). NVD names are lowercase words joined by '_' that keep '-' and '.' inside a word
 * ("x10sll-f", "zbook_fury_15.6_inch_g8"), usually without the vendor.
 */
public final class ModelNames {

	private static final Pattern TRADEMARKS = Pattern.compile("\\((r|tm)\\)");

	/** A '-' or '.' that doesn't join two letters or digits, as in "-[7X06CTO1WW]-": a separator, like a space. */
	private static final Pattern LOOSE_PUNCTUATION = Pattern.compile("(?<![a-z0-9])[-.]|[-.](?![a-z0-9])");

	private static final Pattern SEPARATORS = Pattern.compile("[^a-z0-9.\\-]+");

	private static final Pattern PUNCTUATION = Pattern.compile("[-.]");

	private static final Pattern VENDOR_PREFIX = Pattern.compile("^(dell|hp|hewlett[-_]packard|hpe|lenovo|asus|acer"
			+ "|apple|fujitsu|toshiba|samsung|msi|huawei|intel|gigabyte|supermicro|cisco|inspur)_");

	private static final Pattern FORM_FACTOR_SUFFIX = Pattern.compile("_(notebook_pc|laptop_pc|mobile_workstation"
			+ "|desktop_pc|all_in_one_pc|tower_pc|small_form_factor_pc|sff|pc|laptop|notebook|series)$");

	/**
	 * A generation as a whole word: "7th" or "7th_gen" (group 1 is the number), "gen_9", "gen9" or "gen_2i" (group 2)
	 * and HP's "g5".
	 */
	private static final Pattern GENERATION = Pattern.compile(
			"(?<![^_])(?:(\\d{1,2})(?:st|nd|rd|th)(?:_gen)?|gen_?(\\d{1,2})[a-z]?|g\\d{1,2})(?![^_])");

	private static final Pattern DIGIT = Pattern.compile("\\d");

	private static final Pattern LETTER = Pattern.compile("[a-z]");

	private ModelNames() {
	}

	/** Lowercase, without (R) and (TM), words joined by '_', keeping '-' and '.' between letters or digits. */
	public static String normalize(String text) {
		String lower = TRADEMARKS.matcher(text.toLowerCase(Locale.ROOT)).replaceAll("");
		String spaced = LOOSE_PUNCTUATION.matcher(lower).replaceAll(" ");
		return trimUnderscores(SEPARATORS.matcher(spaced).replaceAll("_"));
	}

	/**
	 * Candidate product names, longest first: the whole model name, then without the vendor and words such as
	 * "Notebook PC", then dropping words from the end (Lenovo adds its machine type codes there). The same follows
	 * with '-' and '.' turned into '_', and with the series in front when the model name lacks it. A generation
	 * ("7th") is also written as NVD writes it ("7th_gen", "gen_7") and is never dropped: a name without it goes to
	 * the family keys.
	 */
	public static ModelKeys keys(String series, String model) {
		List<String> modelKeys = new ArrayList<>();
		List<String> familyKeys = new ArrayList<>();
		String name = normalize(model);
		String seriesName = normalize(series);
		List<String> names = new ArrayList<>(List.of(name));
		if (!seriesName.isEmpty() && !name.startsWith(seriesName)) {
			names.add(seriesName + "_" + name);
		}
		for (String nvdStyle : names) {
			addKeys(modelKeys, familyKeys, nvdStyle, true);
			String plain = PUNCTUATION.matcher(nvdStyle).replaceAll("_");
			if (!plain.equals(nvdStyle)) {
				addKeys(modelKeys, familyKeys, plain, false);
			}
		}
		familyKeys.removeAll(modelKeys);
		return new ModelKeys(List.copyOf(modelKeys), List.copyOf(familyKeys));
	}

	/** oneWord: whether a key may be a single word (only where words are whole words of the name). */
	private static void addKeys(List<String> modelKeys, List<String> familyKeys, String normalized, boolean oneWord) {
		String name = VENDOR_PREFIX.matcher(normalized).replaceFirst("");
		Matcher generation = GENERATION.matcher(name);
		if (!generation.find()) {
			addTruncations(modelKeys, name, 1, oneWord);
			return;
		}
		String before = name.substring(0, generation.start());
		String after = name.substring(generation.end());
		Integer number = generationNumber(generation);
		for (String form : generationForms(generation.group(), number)) {
			addTruncations(modelKeys, before + form + after, (before + form).split("_").length, oneWord);
		}
		// The first generation of a line often has no number in NVD: thinkpad_t14s_firmware is the T14s Gen 1
		List<String> withoutGeneration = Integer.valueOf(1).equals(number) ? modelKeys : familyKeys;
		add(withoutGeneration, withoutFormFactor(trimUnderscores(before)), oneWord);
	}

	/** The name as it is, then without form factor words and dropping words from the end down to minWords. */
	private static void addTruncations(List<String> keys, String name, int minWords, boolean oneWord) {
		add(keys, name, oneWord);
		List<String> words = Arrays.asList(name.split("_"));
		for (int length = words.size(); length >= minWords; length--) {
			add(keys, withoutFormFactor(String.join("_", words.subList(0, length))), oneWord);
		}
	}

	/** The number of "7th", "7th_gen", "gen_7" or "gen7"; null for "g5" or "gen_2i", which are kept as they are. */
	private static Integer generationNumber(Matcher generation) {
		String token = generation.group();
		if (generation.group(1) != null) {
			return Integer.valueOf(generation.group(1));
		}
		if (generation.group(2) != null && Character.isDigit(token.charAt(token.length() - 1))) {
			return Integer.valueOf(generation.group(2));
		}
		return null;
	}

	/** The generation as it is and, if it has a number, as "7th", "7th_gen", "gen_7" and "gen7". */
	private static Set<String> generationForms(String token, Integer number) {
		Set<String> forms = new LinkedHashSet<>(List.of(token));
		if (number != null) {
			String nth = number + ordinal(number);
			forms.addAll(List.of(nth, nth + "_gen", "gen_" + number, "gen" + number));
		}
		return forms;
	}

	private static String ordinal(int number) {
		if (number % 100 >= 11 && number % 100 <= 13) {
			return "th";
		}
		return switch (number % 10) {
			case 1 -> "st";
			case 2 -> "nd";
			case 3 -> "rd";
			default -> "th";
		};
	}

	/**
	 * A key has a digit ("thinkpad" names a family, not a model) and two words or more; one word is enough with
	 * letters, digits and five characters or more ("x10sll-f", "nuc10i3fnh"), where words are whole words of the name.
	 */
	private static void add(List<String> keys, String key, boolean oneWord) {
		boolean valid = DIGIT.matcher(key).find()
				&& (key.contains("_") || (oneWord && LETTER.matcher(key).find() && key.length() >= 5));
		if (valid && !keys.contains(key)) {
			keys.add(key);
		}
	}

	/** Drops trailing words such as "_notebook_pc" or "_sff", up to three times ("..._sff_pc"). */
	private static String withoutFormFactor(String name) {
		for (int i = 0; i < 3; i++) {
			String shorter = FORM_FACTOR_SUFFIX.matcher(name).replaceFirst("");
			if (shorter.equals(name)) {
				break;
			}
			name = shorter;
		}
		return name;
	}

	private static String trimUnderscores(String text) {
		int start = 0;
		int end = text.length();
		while (start < end && text.charAt(start) == '_') {
			start++;
		}
		while (end > start && text.charAt(end - 1) == '_') {
			end--;
		}
		return text.substring(start, end);
	}

}
