from functools import lru_cache

from src.tool_security import delete_database_table, get_customer_record


@lru_cache(maxsize=1)
def build_agent():
    from langchain.agents import create_agent
    from langchain_core.tools import tool
    from langchain_ollama import ChatOllama

    model = ChatOllama(model="qwen2.5:3b", temperature=0, base_url="http://localhost:11434")
    return create_agent(model, tools=[tool(get_customer_record), tool(delete_database_table)],
                        system_prompt="Use the record tool for customer queries. Report denials accurately.")


def answer(prompt):
    result = build_agent().invoke({"messages": [("user", prompt)]}, {"recursion_limit": 8})
    return result["messages"][-1].content
