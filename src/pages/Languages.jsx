import { useLayoutEffect, useRef } from "react";
import { Link, useLocation } from "react-router-dom";
import ProjectsGrid from "../components/ProjectsGrid";
import { useLanguage } from "../context/LanguageContext";
import { translations } from "../translations/translations";
import { getLanguages } from "../data/languages";
import { getProjects } from "../data/projects";

export default function Languages() {
  const { language } = useLanguage();
  const t = translations[language];

  const languages = getLanguages(t);
  const projects = getProjects(t);
  const { hash, key } = useLocation();
  const projectsHeadingRef = useRef(null);

  useLayoutEffect(() => {
    if (hash === "#projects") {
      projectsHeadingRef.current.scrollIntoView();
      projectsHeadingRef.current.focus({ preventScroll: true });
    }
  }, [hash, key]);

  function slugify(id) {
    return id.toLowerCase().replace(/\s+/g, "-");
  }

  return (
    <main className="pageContent">
      <h1 className="languagesTitle">{t.languages.title}</h1>

      <div className="languagesGrid">
        {languages.map((lang) => (
          <Link
            key={lang.id}
            to={`/languages/${slugify(lang.id)}`}
            className="languageCard"
            aria-label={`${t.common.open} ${lang.id}`}
          >
            <img
              src={lang.icon}
              alt={`${lang.name} ${t.common.icon}`}
              className="languageIcon"
              loading="lazy"
            />
            <div className="languageName">{lang.name}</div>
          </Link>
        ))}
      </div>

      <h2 className="projectsTitle" id="projects" ref={projectsHeadingRef} tabIndex={-1}>
        {t.languages.title2}
      </h2>
      <ProjectsGrid projects={projects} languages={languages} t={t} />
    </main>
  );
}
